"""Optimistic edit check for objects that have no ``updated_at`` of their own (R23).

Two people open the same object, both change something, the second save would silently overwrite the first. The server
sends a ``version`` with the object (a short fingerprint of what is editable), the editor sends it back as
``expected_version``, and a save whose version no longer fits is refused with "changed in the meantime, reload". The
check is optional on purpose: a script that does not send a version keeps working as before.
"""
import hashlib
import json

from app.errors import ErrorCode, api_error


def version_of(**editable) -> str:
    """A stable fingerprint of the editable values (order of keys and of sets does not matter)."""
    canonical = json.dumps(editable, sort_keys=True, default=lambda o: sorted(o) if isinstance(o, (set, frozenset)) else str(o), separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()[:16]


def ensure_current(expected: str | None, current: str) -> None:
    if expected is not None and expected != current:
        raise api_error(409, ErrorCode.EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87)


def ensure_current_time(expected, current) -> None:
    """The same for objects that do have ``updated_at``."""
    if expected is not None and expected != current:
        raise api_error(409, ErrorCode.EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87)
