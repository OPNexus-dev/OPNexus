"""Authentication core: password hashing, server-side sessions, brute-force
protection and the initial admin bootstrap.

Two roles ("admin", "read_only"), no orgs; API tokens live in api_token_service — see
AdminUser/AuthMiddleware for how a role is enforced. Originally mirrored
InfraPanel's own app/services/auth_service.py (single-admin-only); the role
column and its enforcement are OPNexus-specific additions on top of that.

Design notes
------------
* Passwords are hashed with Argon2id (argon2-cffi). On every successful
  login we transparently re-hash if the cost parameters changed.
* Sessions are stored server-side so they can be revoked. The database only
  ever holds the SHA-256 of the random session token; the raw token lives
  solely in the client's httpOnly cookie. A DB leak therefore cannot be
  turned into a valid session.
* Login attempts are rate-limited per (ip, username) with a temporary
  lockout to blunt online brute-force / credential-stuffing. An attempt is
  reserved before it is checked, so parallel requests share one budget;
  wrong second-factor codes are also counted per account.
* Unknown usernames still trigger a dummy verify so response timing does
  not reveal whether the account exists.
"""

import asyncio
import hashlib
import logging
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from sqlalchemy import delete, func, or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app import runtime_settings
from app.config import settings
from app.errors import ErrorCode, api_error
from app.models.user import AdminUser, Session
from app.services import totp_service

logger = logging.getLogger(__name__)

_ph = PasswordHasher()

# Pre-computed hash of a random string, used to equalise timing for logins
# against a non-existent username (defends against username enumeration).
_DUMMY_HASH = _ph.hash(secrets.token_urlsafe(32))

SESSION_TOKEN_BYTES = 32

# Serializes the first-start account creation of several backends (policy_lock and leader.py use 728194031-33).
_BOOTSTRAP_LOCK_KEY = 728194034


# ── Password hashing ─────────────────────────────────────────────────────

def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        _ph.verify(stored_hash, password)
        return True
    except (VerifyMismatchError, InvalidHashError):
        return False


# Argon2 is deliberately expensive (CPU and ~64 MiB each). Run on the default
# executor so the single event loop (health checks, deploy/rollback sweeps)
# keeps running, and cap how many run — and how many may queue — at once so a
# flood of login attempts cannot exhaust CPU/memory or the thread pool.
_HASH_CONCURRENCY = 4
_HASH_MAX_WAITING = 32
_hash_slots = asyncio.Semaphore(_HASH_CONCURRENCY)
_hash_waiting = 0


async def _bounded(function, *args):
    global _hash_waiting
    if _hash_waiting >= _HASH_MAX_WAITING:
        raise api_error(503, ErrorCode.TOO_MANY_LOGIN_ATTEMPTS, wait=5)
    _hash_waiting += 1
    try:
        async with _hash_slots:
            return await asyncio.to_thread(function, *args)
    finally:
        _hash_waiting -= 1


async def hash_password_async(password: str) -> str:
    return await _bounded(hash_password, password)


async def verify_password_async(stored_hash: str, password: str) -> bool:
    return await _bounded(verify_password, stored_hash, password)


def needs_rehash(stored_hash: str) -> bool:
    try:
        return _ph.check_needs_rehash(stored_hash)
    except InvalidHashError:
        return True


# ── Brute-force protection (in-memory, per process) ──────────────────────

@dataclass
class _AttemptRecord:
    failures: list[float] = field(default_factory=list)
    locked_until: float = 0.0


class _Attempt:
    """One reserved attempt. Use it as ``with throttle.reserve(...) as attempt:`` and call ``fail()`` or ``succeed()``
    once the outcome is known; whatever else ends the block (an error, a cancelled request, an outcome that is no
    failure such as "code missing") gives the place back uncounted."""

    def __init__(self, owner: "_LoginThrottle", ip: str, username: str) -> None:
        self._owner, self._ip, self._username = owner, ip, username
        self._open = True

    def release(self) -> None:
        if self._open:
            self._open = False
            self._owner._release(self._ip, self._username)

    def fail(self) -> None:
        self.release()
        self._owner.record_failure(self._ip, self._username)

    def succeed(self) -> None:
        self.release()
        self._owner.reset(self._ip, self._username)

    def __enter__(self) -> "_Attempt":
        return self

    def __exit__(self, *exc) -> None:
        self.release()


class _LoginThrottle:
    """Failed-attempt limiter with two independent buckets per window:

    * ``ip::username`` — targeted guessing against the one account
    * ``ip`` — spraying across many usernames from one source

    A login is blocked while *either* bucket is locked out.

    ``reserve`` takes a place in both buckets before the credentials are
    checked. Places in use count towards the limit but never start a lockout;
    only ``record_failure`` does. There is no ``await`` between looking and
    reserving, which makes it atomic within the one backend process.

    All state is bounded: records whose window and lockout have both passed
    are dropped, and a hard cap evicts the least recently active entries, so
    a stream of made-up usernames/sources cannot grow memory without limit.
    """

    MAX_RECORDS = 20_000
    MAX_COUNTERS = 5_000
    COUNTER_TTL_SECONDS = 24 * 3600
    _PURGE_EVERY_SECONDS = 30.0
    RETRY_IN_FLIGHT_SECONDS = 2   # told to a caller who is only refused because other attempts are still being checked

    def __init__(self) -> None:
        self._records: dict[str, _AttemptRecord] = {}
        # Attempts being checked right now, per bucket key (kept apart from the records: purging or resetting those must
        # not lose a place in use). Bounded by the number of open requests; a key goes away with its last attempt.
        self._in_flight: dict[str, int] = {}
        # Total failures per username since their last successful login —
        # informational only (shown to the user after login), separate from
        # the rolling lockout windows above: username -> (count, last_failure).
        # In-memory/per-process like the rest of this throttle, so it resets
        # on a backend restart.
        self._failures_since_success: dict[str, tuple[int, float]] = {}
        self._last_purge = 0.0

    @staticmethod
    def _user_key(ip: str, username: str) -> str:
        return f"u:{ip}::{username.lower()}"

    @staticmethod
    def _ip_key(ip: str) -> str:
        return f"i:{ip}"

    def _retry_after_key(self, key: str) -> int:
        rec = self._records.get(key)
        if not rec:
            return 0
        remaining = rec.locked_until - time.monotonic()
        return int(remaining) + 1 if remaining > 0 else 0

    @staticmethod
    def _last_activity(rec: _AttemptRecord) -> float:
        return max([rec.locked_until, *rec.failures]) if rec.failures or rec.locked_until else 0.0

    def _purge(self, now: float, *, force: bool = False) -> None:
        if not force and now - self._last_purge < self._PURGE_EVERY_SECONDS and len(self._records) < self.MAX_RECORDS:
            return
        self._last_purge = now
        window = runtime_settings.value("login_window_seconds")
        for key in [
            k for k, r in self._records.items()
            if r.locked_until <= now and all(now - t >= window for t in r.failures)
        ]:
            del self._records[key]
        if len(self._records) > self.MAX_RECORDS:
            # Still over the cap with live entries: drop the stalest unlocked ones first.
            stale = sorted(self._records, key=lambda k: (self._records[k].locked_until > now, self._last_activity(self._records[k])))
            for key in stale[: len(self._records) - self.MAX_RECORDS]:
                del self._records[key]
        for name in [n for n, (_, ts) in self._failures_since_success.items() if now - ts > self.COUNTER_TTL_SECONDS]:
            del self._failures_since_success[name]
        if len(self._failures_since_success) > self.MAX_COUNTERS:
            oldest = sorted(self._failures_since_success, key=lambda n: self._failures_since_success[n][1])
            for name in oldest[: len(self._failures_since_success) - self.MAX_COUNTERS]:
                del self._failures_since_success[name]

    def _record_key(self, key: str, max_attempts: int) -> None:
        now = time.monotonic()
        rec = self._records.setdefault(key, _AttemptRecord())
        window = runtime_settings.value("login_window_seconds")
        rec.failures = [t for t in rec.failures if now - t < window]
        rec.failures.append(now)
        if len(rec.failures) >= max_attempts:
            rec.locked_until = now + runtime_settings.value("login_lockout_seconds")
            rec.failures.clear()

    def retry_after(self, ip: str, username: str) -> int:
        """Seconds the caller must wait, or 0 if not currently locked out."""
        self._purge(time.monotonic())
        return max(
            self._retry_after_key(self._user_key(ip, username)),
            self._retry_after_key(self._ip_key(ip)),
        )

    def _full(self, key: str, max_attempts: int) -> bool:
        running = self._in_flight.get(key, 0)
        if not running:
            return False     # not locked out and nothing else running: one attempt is always possible
        now, window = time.monotonic(), runtime_settings.value("login_window_seconds")
        rec = self._records.get(key)
        failures = sum(1 for t in rec.failures if now - t < window) if rec else 0
        return failures + running >= max_attempts

    def reserve(self, ip: str, username: str) -> _Attempt:
        """Take a place for one attempt, or answer 429 (locked out, or the budget is used up by attempts still running)."""
        wait = self.retry_after(ip, username)
        user_key, ip_key = self._user_key(ip, username), self._ip_key(ip)
        if wait == 0 and (self._full(user_key, runtime_settings.value("login_max_attempts"))
                          or self._full(ip_key, runtime_settings.value("login_ip_max_attempts"))):
            wait = self.RETRY_IN_FLIGHT_SECONDS
        if wait > 0:
            raise api_error(429, ErrorCode.TOO_MANY_LOGIN_ATTEMPTS, wait=wait)
        for key in (user_key, ip_key):
            self._in_flight[key] = self._in_flight.get(key, 0) + 1
        return _Attempt(self, ip, username)

    def _release(self, ip: str, username: str) -> None:
        for key in (self._user_key(ip, username), self._ip_key(ip)):
            left = self._in_flight.get(key, 0) - 1
            if left > 0:
                self._in_flight[key] = left
            else:
                self._in_flight.pop(key, None)

    def record_failure(self, ip: str, username: str) -> None:
        self._purge(time.monotonic())
        self._record_key(self._user_key(ip, username), runtime_settings.value("login_max_attempts"))
        self._record_key(self._ip_key(ip), runtime_settings.value("login_ip_max_attempts"))
        key = username.lower()
        count, _ = self._failures_since_success.get(key, (0, 0.0))
        self._failures_since_success[key] = (count + 1, time.monotonic())

    def reset(self, ip: str, username: str) -> None:
        self._records.pop(self._user_key(ip, username), None)

    def pop_failures_since_success(self, username: str) -> int:
        """Read and clear the failure count for a username, called on a
        successful login so the count reflects only attempts since then."""
        return self._failures_since_success.pop(username.lower(), (0, 0.0))[0]


throttle = _LoginThrottle()
# Separate budget for the self-service security endpoints (2FA setup/enable/
# disable, password change): keyed by (user id, action) instead of (ip,
# username), so repeating the request from a stolen session cannot be used to
# guess the password or a second-factor code without limit.
account_throttle = _LoginThrottle()
# Wrong second-factor codes at the sign-in, per ACCOUNT whatever address they come from. Only reached with the right
# password, so somebody who does not know it cannot use this to keep the owner out. Kept apart from account_throttle,
# whose per-account total would otherwise let failed sign-ins block the security pages of the signed-in owner.
code_throttle = _LoginThrottle()
LOGIN_CODE = "login-code"


def code_budget(user: AdminUser) -> str:
    """Whose wrong codes are counted together: the account with its current password and authenticator. A reset of either one,
    in the web interface or by a command on the server (another process), therefore starts with a fresh budget."""
    current = f"{user.password_hash}|{totp_service.read_secret(user.id) or ''}"
    return f"{user.id}:{hashlib.sha256(current.encode()).hexdigest()[:16]}"


# ── Idle timeout and mandatory second factor (both optional, off by default) ──

ACTIVITY_HEADER = "x-opnexus-activity"       # sent by the web interface after user input; pages poll, so a plain request is no activity
IDLE_HEADER = "X-OPNexus-Idle-Timeout"       # tells the web interface that the idle timeout is on (seconds)
IDLE_WRITE_EVERY = timedelta(seconds=60)     # sessions.last_used_at is written at most this often
# What the stored time may lag behind the last input: IDLE_WRITE_EVERY plus the delay until it is reported (web interface 20 s,
# GUI gateway 30 s). A session ends after the timeout without input, at the latest this much later - never earlier.
IDLE_GRACE = timedelta(seconds=120)
IDLE_MINIMUM = timedelta(minutes=5)          # also for a value that did not go through the web interface's own check


def idle_timeout(seconds: int | None = None) -> timedelta | None:
    """The idle timeout in effect (or the one ``seconds`` stands for); None = off."""
    if seconds is None:
        seconds = runtime_settings.value("session_idle_timeout_minutes")
    return max(timedelta(seconds=seconds), IDLE_MINIMUM) if seconds > 0 else None


def session_live(session: Session, now: datetime | None = None) -> bool:
    """Not expired and, with the idle timeout on, used recently enough. Every place that accepts a session asks this."""
    now = now or _now()
    if session.expires_at <= now:
        return False
    idle = idle_timeout()
    return idle is None or now - (session.last_used_at or session.created_at) <= idle + IDLE_GRACE


def counts_as_activity(request) -> bool:
    """A writing request, or any request the web interface marked as following user input."""
    return request.method in ("POST", "PUT", "PATCH", "DELETE") or request.headers.get(ACTIVITY_HEADER) == "1"


async def touch_session(db: AsyncSession, token_hash: str) -> None:
    """Record activity of a session that was just found to be live. Writes (and commits) at most once a minute; with the idle
    timeout off nothing is written at all."""
    if idle_timeout() is None:
        return
    now = _now()
    result = await db.execute(update(Session).where(
        Session.token_hash == token_hash, or_(Session.last_used_at.is_(None), Session.last_used_at < now - IDLE_WRITE_EVERY)
    ).values(last_used_at=now).execution_options(synchronize_session=False))
    if result.rowcount:
        await db.commit()


def _ran_idle(idle: timedelta, now: datetime):
    """The rows session_live refuses for idling, as a condition for the database."""
    return func.coalesce(Session.last_used_at, Session.created_at) < now - idle - IDLE_GRACE


async def end_idle_session(db: AsyncSession, token_hash: str) -> None:
    """Remove a session that was refused for idling, so that an older version (which knows no idle timeout) cannot revive it after a
    rollback. The condition is checked again by the delete: activity recorded meanwhile keeps the row."""
    idle = idle_timeout()
    if idle is None:
        return
    result = await db.execute(delete(Session).where(Session.token_hash == token_hash, _ran_idle(idle, _now()))
                              .execution_options(synchronize_session=False))
    if result.rowcount:
        await db.commit()


async def apply_idle_timeout_change(db: AsyncSession, old_seconds: int, new_seconds: int) -> None:
    """Belongs to the transaction that saves the setting (no commit here). Switched on: open sessions start counting now.
    Changed or switched off: sessions that had already run out under the old value are removed first, so that none comes back."""
    old, new = idle_timeout(old_seconds), idle_timeout(new_seconds)
    if old == new:
        return
    now = _now()
    if old is not None:
        await db.execute(delete(Session).where(_ran_idle(old, now)).execution_options(synchronize_session=False))
    else:
        await db.execute(update(Session).values(last_used_at=now).execution_options(synchronize_session=False))


def second_factor_missing(user: AdminUser) -> bool:
    """A local account without a second factor while it is mandatory. Single sign-on accounts are the provider's business."""
    return bool(runtime_settings.value("require_second_factor")) and user.auth_source == "local" and not user.totp_enabled


# ── Sessions ───────────────────────────────────────────────────────────

def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def create_session(
    db: AsyncSession,
    user: AdminUser,
    *,
    user_agent: str | None = None,
    ip_address: str | None = None,
    verified_hash: str | None = None,
    verified_totp: bool | None = None,
    lifetime_seconds: int | None = None,
) -> tuple[str, datetime]:
    """Create a session, returning the raw token (to be set as a cookie) and its expiry.

    ``verified_hash`` is the password hash the caller just authenticated
    against. The user row is re-read under a row lock first: a password
    change/reset that committed while the (slow) password check was running
    changed the hash, and the login must not outlive that revocation.

    ``verified_totp`` is whether the caller checked a second factor. Two-factor
    enabled in the meantime (it also revoked every session) means this login
    was decided without it and must start over.
    """
    user_id = user.id
    if verified_hash is not None or verified_totp is not None:
        locked_hash, locked_totp = (await db.execute(
            select(AdminUser.password_hash, AdminUser.totp_enabled).where(AdminUser.id == user_id).with_for_update()
        )).one()
        if verified_hash is not None and locked_hash != verified_hash:
            await db.rollback()
            raise api_error(401, ErrorCode.UNGUELTIGER_BENUTZERNAME_ODER_PASSWORT)
        if locked_totp and not verified_totp:
            await db.rollback()
            raise api_error(401, ErrorCode.TOTP_REQUIRED)
    token = secrets.token_urlsafe(SESSION_TOKEN_BYTES)
    expires_at = _now() + timedelta(seconds=lifetime_seconds or runtime_settings.value("session_lifetime_days"))
    session = Session(
        user_id=user_id,
        token_hash=_hash_token(token),
        expires_at=expires_at,
        last_used_at=_now(),
        user_agent=(user_agent or "")[:255] or None,
        ip_address=ip_address,
    )
    db.add(session)
    stale = Session.expires_at < _now()
    idle = idle_timeout()
    if idle is not None:
        stale = or_(stale, _ran_idle(idle, _now()))
    await db.execute(delete(Session).where(Session.user_id == user_id, stale).execution_options(synchronize_session=False))
    await db.commit()
    return token, expires_at


async def resolve_session(db: AsyncSession, token: str, *, activity: bool = False) -> AdminUser | None:
    """``activity``: this request follows user input and keeps the session from running idle."""
    if not token:
        return None
    result = await db.execute(select(Session).where(Session.token_hash == _hash_token(token)))
    session = result.scalar_one_or_none()
    if session is None:
        return None
    if not session_live(session):
        await end_idle_session(db, session.token_hash)
        return None
    if activity:
        await touch_session(db, session.token_hash)
    return await db.get(AdminUser, session.user_id)


async def revoke_session(db: AsyncSession, token: str) -> None:
    if not token:
        return
    await db.execute(delete(Session).where(Session.token_hash == _hash_token(token)))
    await db.commit()


async def revoke_sessions(db: AsyncSession, user_id, *, keep_token: str | None = None, commit: bool = True) -> None:
    """Delete every session of an account (optionally sparing the caller's own).
    With ``commit=False`` the deletion joins the caller's transaction, so a
    credential change and the revocation succeed or fail together."""
    query = delete(Session).where(Session.user_id == user_id)
    if keep_token:
        query = query.where(Session.token_hash != _hash_token(keep_token))
    await db.execute(query)
    if commit:
        await db.commit()


# ── Authentication ────────────────────────────────────────────────────

async def authenticate(db: AsyncSession, username: str, password: str) -> AdminUser | None:
    """Verify user name and password. Returns the user on success, else None.

    Performs a dummy verify on an unknown username to keep timing roughly
    constant. Changes nothing: once the whole sign-in passed (second factor
    included) the caller runs upgrade_password_hash() and finalize_login().
    """
    result = await db.execute(select(AdminUser).where(AdminUser.username == username))
    user = result.scalar_one_or_none()

    if user is None:
        await verify_password_async(_DUMMY_HASH, password)
        return None

    if not await verify_password_async(user.password_hash, password):
        return None

    await db.commit()
    return user


async def upgrade_password_hash(db: AsyncSession, user: AdminUser, password: str, verified_hash: str) -> str:
    """Re-hash the password if the Argon2 parameters changed. Returns the hash this sign-in now stands on (for create_session).

    Only after the whole sign-in passed: the hash is part of code_budget(), so it must not change while codes are still being
    checked. The hash is only replaced if it is still the one that was verified, so a reset that committed meanwhile stays."""
    if not needs_rehash(verified_hash):
        return verified_hash
    new_hash = await hash_password_async(password)
    result = await db.execute(
        update(AdminUser).where(AdminUser.id == user.id, AdminUser.password_hash == verified_hash)
        .values(password_hash=new_hash).execution_options(synchronize_session=False)
    )
    await db.commit()
    await db.refresh(user, ["password_hash"])
    if result.rowcount:
        return new_hash
    # Changed meanwhile: by a parallel sign-in with the same password (fine), or by a reset (create_session then refuses).
    return user.password_hash if await verify_password_async(user.password_hash, password) else verified_hash


async def finalize_login(db: AsyncSession, user: AdminUser, ip: str) -> None:
    """Record the login. Stashes the *previous* login timestamp/IP as transient
    (non-persisted) attributes on the user, so the caller can show "last login
    was ...". Split from authenticate() so a user with a second factor is only
    stamped once that factor passed."""
    user.previous_login_at = user.last_login_at  # type: ignore[attr-defined]
    user.previous_login_ip = user.last_login_ip  # type: ignore[attr-defined]
    user.last_login_at = _now()
    user.last_login_ip = ip
    await db.commit()


# ── Bootstrap ─────────────────────────────────────────────────────────

async def bootstrap_admin(db: AsyncSession) -> None:
    """Ensure the admin account exists. Two backends starting on an empty database at once (HA, a second stack) are
    serialized here; the second one then sees the account of the first."""
    await db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _BOOTSTRAP_LOCK_KEY})
    existing = await db.execute(select(AdminUser.id).limit(1))
    if existing.first() is not None:
        await db.commit()  # releases the lock
        return

    password = settings.admin_password.strip()
    generated = False
    if not password:
        password = secrets.token_urlsafe(18)
        generated = True
    elif len(password) < 12:
        logger.warning(
            "ADMIN_PASSWORD is shorter than 12 characters — please choose a "
            "stronger password."
        )

    user = AdminUser(username=settings.admin_username, password_hash=hash_password(password), role="admin")
    db.add(user)
    await db.commit()

    if generated:
        logger.warning(
            "\n%s\n  No ADMIN_PASSWORD set — created admin user '%s' with a\n"
            "  generated password:\n\n      %s\n\n"
            "  Log in and change it now. This is shown only once.\n"
            "  Lost it?  ./opnexus password   (sets and prints a new one)\n%s",
            "=" * 64, settings.admin_username, password, "=" * 64,
        )
    else:
        logger.info("Created admin user '%s' from configuration.", settings.admin_username)
