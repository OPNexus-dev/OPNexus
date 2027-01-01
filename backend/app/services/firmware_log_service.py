"""The log of the firmware updates OPNexus started (1.47, B-8).

Why OPNexus keeps its own copy: `GET core/firmware/upgradestatus` answers the log of the LAST firmware action of the firewall, one shared file for
every check, update and plugin job. The next "check for updates" overwrites it, and a restart may clear it (P2 API probe 2026-12-18: the log of a
firewall that had just restarted came back empty). So OPNexus opens a row (``open_run``) right before it hands an update or major upgrade to the
firewall, and the leader loop (``poll_open_runs``, main.py "firmware-log") copies the log while the job runs, until the firewall reports the end.

What is stored (the only writes of this module, all in OPNexus' own database; the firewall is only read, `running` and `upgradestatus`):

* the log, redacted (``sanitize``: URLs lose user info, query strings and key-like path parts, UUIDs, PEM blocks and ``name=value`` secrets go,
  the API key and secret of the firewall itself are removed wherever they appear), checked once more afterwards (a line that still looks like a
  secret is replaced as a whole), cut to ``MAX_LOG_CHARS`` (beginning and end are kept) and without control characters;
* the outcome: what the firewall reported (done, reboot, error) or what OPNexus could not see (no_log, lost, timeout);
* only the last ``KEEP_PER_HOST`` runs per firewall.

A log counts as the log of THIS run only after the firewall was seen busy, or when it starts the way an update or upgrade log does
(``***GOT REQUEST TO UPDATE***``, UNCHECKED live: from the firmware scripts of opnsense/core). Otherwise the old log of a check that is still in
the file could be taken for the update. When neither happens within ``GRACE`` the run ends as ``no_log``.
"""
from __future__ import annotations

import hashlib
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.firmware_run_log import FirmwareRunLog
from app.models.host import OpnsenseHost
from app.services import opnsense_client as client
from app.services import opnsense_secret_store, redaction
from app.services.opnsense_client import OpnsenseAPIError

logger = logging.getLogger(__name__)

ACTIONS = ("update", "major_update")
MAX_LOG_CHARS = 60_000          # stored; the head and the tail of a longer log are kept
HEAD_CHARS = 6_000
MAX_RAW_CHARS = 400_000         # read from the firewall; of a longer answer only the end is looked at
KEEP_PER_HOST = 10
GRACE = timedelta(minutes=10)               # no sign of THIS job after this long: the run ends as "no_log"
LOST_AFTER = timedelta(minutes=20)          # the firewall does not answer for this long (and a log was kept): "lost"
TIMEOUT = {"update": timedelta(minutes=90), "major_update": timedelta(minutes=180)}
FINAL = ("done", "reboot", "error")
REMOVED_LINE = "[line removed: possible secret]"
CUT_MARK = "\n[... {n} characters left out ...]\n"
_REDACTED = "[redacted]"

_START = re.compile(r"\*{3}\s*GOT REQUEST TO (?:UPDATE|UPGRADE)\b", re.IGNORECASE)
# An address with a scheme: group 2, with what stands in front of its first letter in group 1. Tried only where a word starts, so that a long word is read once.
_URL = re.compile(r"(?<![A-Za-z0-9+.\-])([0-9+.\-]*)([A-Za-z][A-Za-z0-9+.\-]*://[^\s\"'<>]+)")
_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_KEYLIKE = re.compile(r"(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{20,}|[0-9a-fA-F]{16,}")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# What must not be left after sanitising (the second look): user info in a URL, a query value, a PEM header, a secret-like name with a value.
_LEFTOVER = (
    re.compile(r"://[^/\s@\[]+@"),
    re.compile(r"\?[^\s#?]*="),       # a "?" ends the search for the "=": the next one starts its own
    re.compile(r"-----BEGIN [A-Z0-9 ]*(?:KEY|CERTIFICATE)"),
    re.compile(r"(?i)\b(?:api[_-]?key|api[_-]?secret|secret|password|passwd|token|psk)\b\s*[=:]\s*(?!\[redacted\])\S"),
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── redaction ────────────────────────────────────────────────────────────────────────────────────────────────

def _url(match: re.Match) -> str:
    address = match.group(2)
    raw = address.rstrip(".,;)")      # punctuation after the address belongs to the sentence
    tail = address[len(raw):]
    scheme, _, rest = raw.partition("://")
    authority, slash, after = rest.partition("/")
    if "@" in authority:
        authority = _REDACTED + "@" + authority.rsplit("@", 1)[1]
    path, qmark, query = after.partition("?")
    path = path.split("#", 1)[0]
    segments = [_REDACTED if _KEYLIKE.fullmatch(s) else s for s in path.split("/")]
    out = f"{match.group(1)}{scheme}://{authority}"
    if slash:
        out += "/" + "/".join(segments)
    if qmark:
        out += "?" + _REDACTED
    return out + tail


def sanitize(text: str, known_secrets: tuple[str, ...] = ()) -> tuple[str, int]:
    """(the text without secrets, how many places were changed). Never raises; the text keeps its line structure."""
    text = text if isinstance(text, str) else ""
    text = _CONTROL.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))
    before = text.count(_REDACTED)
    for secret in known_secrets:
        if secret and len(secret) >= 4:
            text = text.replace(secret, _REDACTED)
    text = _URL.sub(_url, text)
    text = _UUID.sub(_REDACTED, text)
    text = redaction.scrub_text(text)
    return text, max(text.count(_REDACTED) - before, 0)


def leftover(text: str, known_secrets: tuple[str, ...] = ()) -> bool:
    """True when something in ``text`` still looks like a secret (the check that runs after ``sanitize``)."""
    if any(s and len(s) >= 4 and s in text for s in known_secrets):
        return True
    return any(p.search(text) for p in _LEFTOVER)


def prepare(raw: str, known_secrets: tuple[str, ...] = ()) -> tuple[str, int, bool, int]:
    """(text to store, number of redactions, cut?, length of the raw text). Sanitised, checked a second time line by line, then cut to size."""
    raw = raw if isinstance(raw, str) else ""
    chars = len(raw)
    text, count = sanitize(raw[-MAX_RAW_CHARS:], known_secrets)
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if leftover(line, known_secrets):
            lines[i] = REMOVED_LINE
            count += 1
    text = "\n".join(lines).strip("\n")
    cut = False
    if len(text) > MAX_LOG_CHARS or chars > MAX_RAW_CHARS:
        cut = True
        if len(text) > MAX_LOG_CHARS:
            omitted = len(text) - MAX_LOG_CHARS
            tail = MAX_LOG_CHARS - HEAD_CHARS
            text = text[:HEAD_CHARS] + CUT_MARK.format(n=omitted) + text[-tail:]
    return text, count, cut, chars


def _secrets_of(host: OpnsenseHost) -> tuple[str, ...]:
    try:
        return tuple(s for s in (host.api_key, opnsense_secret_store.read_secret(host.id)) if s)
    except Exception:  # noqa: BLE001 - a missing secret file only means there is nothing more to remove
        return (host.api_key,) if host.api_key else ()


# ── writing the run ──────────────────────────────────────────────────────────────────────────────────────────

async def open_run(db: AsyncSession, host: OpnsenseHost, action: str, actor: str, operation_id: uuid.UUID | None, version_before: str | None) -> FirmwareRunLog | None:
    """Called right before the update is handed to the firewall; commits. Never raises: the update must not depend on its log."""
    if action not in ACTIONS:
        return None
    try:
        run = FirmwareRunLog(host_id=host.id, host_name=host.name, operation_id=operation_id, action=action, actor=actor[:150],
                             version_before=(version_before or None) and str(version_before)[:64], started_at=_now(), updated_at=_now())
        db.add(run)
        await db.commit()
        return run
    except Exception:  # noqa: BLE001
        logger.exception("Firmware run log: could not open a row for %s", host.name)
        await db.rollback()
        return None


async def _finish(db: AsyncSession, run: FirmwareRunLog, outcome: str) -> None:
    run.outcome, run.finished_at, run.updated_at = outcome, _now(), _now()
    await db.commit()
    keep = (await db.scalars(select(FirmwareRunLog.id).where(FirmwareRunLog.host_id == run.host_id)
                             .order_by(FirmwareRunLog.started_at.desc()).offset(KEEP_PER_HOST))).all()
    if keep:
        await db.execute(delete(FirmwareRunLog).where(FirmwareRunLog.id.in_(keep), FirmwareRunLog.finished_at.is_not(None)))
        await db.commit()


async def _advance(db: AsyncSession, run: FirmwareRunLog) -> bool:
    """One look at one open run. True while it is still open afterwards."""
    now = _now()
    host = await db.get(OpnsenseHost, run.host_id)
    if host is None:
        await _finish(db, run, "lost")
        return False
    age = now - run.started_at
    try:
        running = (await client.get_firmware_running(host)).get("status")
        progress = await client.get_firmware_update_progress(host)
    except OpnsenseAPIError:
        run.unreachable_since = run.unreachable_since or now
        run.updated_at = now
        if run.log_text and now - run.unreachable_since >= LOST_AFTER:
            await _finish(db, run, "lost")
            return False
        if age >= TIMEOUT[run.action]:
            await _finish(db, run, "timeout" if run.log_text else "lost")
            return False
        await db.commit()
        return True
    run.unreachable_since = None
    if running == "busy":
        run.seen_busy = True
    log = progress.get("log") if isinstance(progress, dict) else None
    log = log if isinstance(log, str) else ""
    status = progress.get("status") if isinstance(progress, dict) else None
    mine = bool(log) and (run.seen_busy or bool(_START.search(log)))
    if mine:
        sha = hashlib.sha256(log[-MAX_RAW_CHARS:].encode("utf-8", "replace")).hexdigest()
        if sha != run.raw_sha:
            text, count, cut, chars = prepare(log, _secrets_of(host))
            run.log_text, run.redactions, run.truncated, run.log_chars, run.raw_sha = text, count, cut, chars, sha
        run.updated_at = now
        if running == "ready" and status in FINAL:
            await _finish(db, run, status)
            return False
    elif running == "ready" and age >= GRACE:
        await _finish(db, run, "no_log")
        return False
    if age >= TIMEOUT[run.action]:
        await _finish(db, run, "timeout")
        return False
    await db.commit()
    return True


async def poll_open_runs(db: AsyncSession) -> int:
    """One round of the leader loop: look at every open run. Returns how many are still open (the loop polls faster while there are some)."""
    runs = (await db.scalars(select(FirmwareRunLog).where(FirmwareRunLog.finished_at.is_(None)).order_by(FirmwareRunLog.started_at))).all()
    still = 0
    for run in runs:
        try:
            still += 1 if await _advance(db, run) else 0
        except Exception:  # noqa: BLE001 - one run must not stop the others
            logger.exception("Firmware run log %s failed", run.id)
            await db.rollback()
            still += 1
    return still


# ── reading ──────────────────────────────────────────────────────────────────────────────────────────────

def summary(run: FirmwareRunLog) -> dict:
    return {"id": str(run.id), "host_id": str(run.host_id), "host_name": run.host_name, "action": run.action, "actor": run.actor,
            "started_at": run.started_at, "finished_at": run.finished_at, "outcome": run.outcome, "version_before": run.version_before,
            "log_chars": run.log_chars, "truncated": run.truncated, "redactions": run.redactions, "has_log": bool(run.log_text)}


def detail(run: FirmwareRunLog) -> dict:
    return {**summary(run), "log": run.log_text}


async def latest_per_host(db: AsyncSession) -> list[FirmwareRunLog]:
    newest = select(FirmwareRunLog.host_id, func.max(FirmwareRunLog.started_at).label("at")).group_by(FirmwareRunLog.host_id).subquery()
    return list((await db.scalars(select(FirmwareRunLog).join(
        newest, (FirmwareRunLog.host_id == newest.c.host_id) & (FirmwareRunLog.started_at == newest.c.at)))).all())


async def runs_of_host(db: AsyncSession, host_id: uuid.UUID, limit: int = KEEP_PER_HOST) -> list[FirmwareRunLog]:
    return list((await db.scalars(select(FirmwareRunLog).where(FirmwareRunLog.host_id == host_id)
                                  .order_by(FirmwareRunLog.started_at.desc()).limit(limit))).all())
