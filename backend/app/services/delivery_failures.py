"""The last failed delivery of a channel, for the settings page (live test B, F5). Kept in memory only: no table, no migration.

A delivery is tried once per transition and never repeated, so a channel that fails was visible only in the server log. The settings page now
shows, per channel, when its last delivery failed and why, until a later delivery of that channel succeeds. The reason is the text of
NotificationDeliveryError, which names the HTTP status or the kind of error and never the URL or the token. After a restart of the server the
memory is empty (the page then shows nothing until the next failure); that is a hint, not a record: the audit log and the server log stay as they were.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

_failures: dict[str, tuple[datetime, str]] = {}
_PREFIX = re.compile(r"^Kanal „[^“]*“ \([a-z]+\): ")      # the page names the channel itself
_LIMIT = 300


def record_failure(channel_id, reason: str) -> None:
    _failures[str(channel_id)] = (datetime.now(timezone.utc), _PREFIX.sub("", reason or "")[:_LIMIT])


def record_success(channel_id) -> None:
    _failures.pop(str(channel_id), None)


def last_failure(channel_id) -> tuple[datetime, str] | None:
    return _failures.get(str(channel_id))


def forget(channel_id) -> None:
    _failures.pop(str(channel_id), None)


def clear() -> None:
    _failures.clear()
