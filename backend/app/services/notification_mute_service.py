"""Acknowledging and muting alarms (1.46, A5).

OPNexus never repeats a message: it tells you when a problem opens and when it is resolved (notification_dedup.py). What was missing is
a way to say "I am on it" and "this firewall is in maintenance, do not bother me for a while":

* **Acknowledge** (``notification_problems.acknowledged_*``): marks one open problem as taken care of by a person, with an optional note.
  It ends with the problem (resolved or back again = a new problem). While acknowledged, no further "opened" message goes out for it
  (the one case that exists: the first message was held back or not delivered yet).
* **Mute** (``notification_mutes``): for ONE firewall, for a limited time (at most MAX_MUTE_HOURS), optionally only for some alarm types.
  Muted problems are still detected and shown in the list (marked, with the time the mute ends); only their messages stop, "opened" and
  "resolved" alike (except the "resolved" of a problem that was announced before the mute began). When the mute ends and the problem is still open, ONE message goes out saying so (the problem was either never
  announced, or it is announced again once with a note).

Problems that must always get through are never held back, neither by a mute nor by an acknowledgement (NEVER_MUTED): the ones that
mean "a change failed to roll back", "two nodes both think they are the master" or "the four-eyes duty is off".
Only problems that name one firewall (``context["host_id"]``) can be muted; cluster- or server-wide ones have no firewall to mute.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.notification import NotificationMute, NotificationProblem
from app.services import notification_i18n

MAX_MUTE_HOURS = 7 * 24
MAX_MUTE_CHAIN = timedelta(days=30)      # a mute that is renewed again and again stops at this, counted from the first start of the chain (P12 M-2); the chain spans overlapping scopes of one firewall
MAX_ACTIVE_MUTES = 200
ACK_NOTE_LIMIT = 500
MUTE_REASON_LIMIT = 300

# Alarm types that no mute and no acknowledgement ever holds back. Reasons: revert_failed / carp_auto_revert_failed: a change that
# could not be taken back is the one thing nobody may miss; network_batch_partial: a batch change that stopped half way (the same class, and the
# same switch as revert_failed); maintenance_unknown: a firmware step in an unknown state; carp_split_brain / ha_split_brain: two masters;
# approvals_disabled: the four-eyes duty was weakened (its check is ALWAYS on for the same reason, F2 1.43); alarm_muted: the message that a
# mute was set or lifted must never be held back by a mute (P12 M-2); setting_api_damaged: a tunable broke the API of a firewall and could not be taken back (1.47 B-5); guarded_change_attention: an unproven rollback or an open conflict of Guarded Change, the same class as revert_failed (1.48). kea_ha_partner stays mutable on purpose (a partner that is taken down for work).
NEVER_MUTED = frozenset({"revert_failed", "carp_auto_revert_failed", "carp_split_brain", "ha_split_brain", "approvals_disabled",
                         "network_batch_partial", "maintenance_unknown", "alarm_muted", "setting_api_damaged", "proxy_change_failed",
                         "guarded_change_attention"})

# Context key added to the message of a problem whose mute has just ended (key and text, German source and English, are in notification_i18n).
MUTE_ENDED_KEY = notification_i18n.MUTE_ENDED_KEY
MUTE_ENDED_TEXT = notification_i18n.MUTE_ENDED_TEXT


def _now() -> datetime:
    return datetime.now(timezone.utc)


def may_be_muted(problem_type: str) -> bool:
    return problem_type not in NEVER_MUTED


def host_of(problem: NotificationProblem) -> str | None:
    """The firewall a problem is about, as the check stored it; None for a problem of a cluster, of the server or of a rule."""
    value = (problem.context or {}).get("host_id")
    return str(value) if value else None


def covers(mute: NotificationMute, problem: NotificationProblem) -> bool:
    host = host_of(problem)
    if host is None or host != str(mute.host_id) or not may_be_muted(problem.problem_type):
        return False
    types = mute.problem_types or []
    return not types or problem.problem_type in types


def muted_until(mutes: list[NotificationMute], problem: NotificationProblem) -> datetime | None:
    """The latest end among the mutes that cover this problem (None = not muted). ``mutes`` must be the active ones."""
    ends = [m.until for m in mutes if covers(m, problem)]
    return max(ends) if ends else None


async def active_mutes(db: AsyncSession, now: datetime | None = None) -> list[NotificationMute]:
    now = now or _now()
    rows = await db.scalars(select(NotificationMute).where(NotificationMute.until > now).order_by(NotificationMute.until))
    return list(rows.all())


async def end_expired(db: AsyncSession, now: datetime | None = None) -> list[NotificationProblem]:
    """Removes the mutes that ran out and returns the open problems that were covered by one of them and by no mute that is still running
    and are not acknowledged: the caller announces them again, once (they carry the note that the mute ended)."""
    now = now or _now()
    expired = list((await db.scalars(select(NotificationMute).where(NotificationMute.until <= now))).all())
    if not expired:
        return []
    running = await active_mutes(db, now)
    hosts = {str(m.host_id) for m in expired}
    open_rows = (await db.scalars(select(NotificationProblem).where(NotificationProblem.status == "open"))).all()
    again = [p for p in open_rows
             if host_of(p) in hosts and any(covers(m, p) for m in expired) and not any(covers(m, p) for m in running)
             and p.acknowledged_at is None]
    await db.execute(delete(NotificationMute).where(NotificationMute.id.in_([m.id for m in expired])))
    for problem in again:
        # a new dict: the JSON column only notices a replaced value. The next check cycle overwrites the context again.
        problem.context = {**(problem.context or {}), MUTE_ENDED_KEY: MUTE_ENDED_TEXT}
    return again


def hold_back(problem: NotificationProblem, transition: str, mutes: list[NotificationMute], now: datetime | None = None) -> bool:
    """True = no message for this transition. Records that an "opened" message was held back (``suppressed_at``)."""
    if not may_be_muted(problem.problem_type):
        return False
    now = now or _now()
    muted = any(covers(m, problem) for m in mutes)
    if transition == "opened":
        if muted or problem.acknowledged_at is not None:
            if problem.suppressed_at is None:
                problem.suppressed_at = now
            return True
        return False
    # "resolved": one that was announced before the mute still gets its "resolved" message while the mute runs (decision P12 N1: a ticket system at
    # the webhook must be able to close its incident). A muted problem nobody was told about stays quiet, and so does the "resolved" of one whose
    # "opened" was held back.
    if problem.last_notified_at is not None:
        return False
    if muted:
        return True
    return problem.suppressed_at is not None


# Control characters have no place in a note: ESC and the other C0/C1 controls (terminal escape sequences in a log viewer), DEL, and the
# bidirectional controls and the zero-width and BOM marks (a text that reads differently from what it is). A normal space, tab or line
# break is only white space and is folded by ``split()`` first (P12 N-6).
_UNWANTED = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")


def clean_note(text: str | None, limit: int) -> str | None:
    value = " ".join(_UNWANTED.sub("", " ".join((text or "").split())).split())
    return value[:limit] or None


def acknowledge(problem: NotificationProblem, user_name: str, note: str | None) -> None:
    problem.acknowledged_by = user_name[:150]
    problem.acknowledged_at = _now()
    problem.ack_note = clean_note(note, ACK_NOTE_LIMIT)


class MuteChainEnded(Exception):
    """The mute is at the end of the longest chain (MAX_MUTE_CHAIN since its first start): it cannot be renewed any more."""

    def __init__(self, until: datetime):
        super().__init__("mute chain limit")
        self.until = until


def _overlap(a: list, b: list) -> bool:
    """Do two mute scopes cover a common alarm type? An empty scope covers every type that may be muted."""
    return not a or not b or bool(set(a) & set(b))


async def create_mute(
    db: AsyncSession, host_id: uuid.UUID, hours: int, problem_types: list[str], reason: str | None, user_name: str,
) -> NotificationMute:
    """One mute per firewall and set of alarm types: asking again for the same scope moves its end (and reason) instead of piling up rows.
    A running mute may be renewed, but never beyond MAX_MUTE_CHAIN after the start of the FIRST one of the chain; one that has ended (even if the
    sweep has not removed it yet) is a new chain: it starts from now. Raises MuteChainEnded when a renewal asks for more than a mute that already runs to the limit.

    The chain belongs to the firewall and the alarms, not to the exact scope (live test B, F6): the start of the chain is the earliest start among the
    RUNNING mutes of this firewall whose scope overlaps the new one (an empty scope overlaps every other). Changing the scope of a running mute ("all"
    to "only resource_threshold" and back) therefore does not begin a new chain; the new row inherits the start of the chain in ``created_at``, so the
    limit survives the end of the row it came from. Mutes whose scopes share no alarm type are independent chains."""
    types = sorted(set(problem_types))
    now = _now()
    until = now + timedelta(hours=hours)
    rows = list(await db.scalars(select(NotificationMute).where(NotificationMute.host_id == host_id)))
    same = next((r for r in rows if sorted(r.problem_types or []) == types), None)
    running = [r for r in rows if r.until > now and _overlap(list(r.problem_types or []), types)]
    start = min((r.created_at for r in running), default=now)
    limit = start + MAX_MUTE_CHAIN
    if same is not None and same.until > now:      # running: the chain goes on, up to its limit
        if until > limit and same.until >= limit:
            raise MuteChainEnded(same.until)       # it already runs to the limit: this renewal would add nothing
    until = min(until, limit)
    if same is not None:
        same.created_at = start                    # a chain that ended starts now; a running one keeps (or inherits) its start
        same.until, same.reason, same.created_by = until, clean_note(reason, MUTE_REASON_LIMIT), user_name[:150]
        return same
    row = NotificationMute(
        id=uuid.uuid4(), host_id=host_id, problem_types=types, until=until, reason=clean_note(reason, MUTE_REASON_LIMIT),
        created_by=user_name[:150], created_at=start,
    )
    db.add(row)
    return row


async def has_running(db: AsyncSession, host_id: uuid.UUID, problem_types: list[str]) -> bool:
    """Whether a running mute of exactly this firewall and set of types exists (a renewal does not count against the limit of mutes)."""
    types = sorted(set(problem_types))
    now = _now()
    rows = await db.scalars(select(NotificationMute).where(NotificationMute.host_id == host_id, NotificationMute.until > now))
    return any(sorted(row.problem_types or []) == types for row in rows)
