"""Secrets of a stored approval request (R18, DESIGN-APPROVAL 5.5).

Only a network change carries secrets in its body (a CARP password, ``network_change_service.SECRET_FIELDS``). They never touch the
database: one file per request, mode 0600 (services/secure_files.py), deleted as soon as the request ends. A file that is not there
when the change is approved (a switch to the standby, a copy of the database without the data directory) ends the request with
APPROVAL_SECRET_MISSING instead of rolling out a change without its password.
"""
import json
import uuid
from pathlib import Path

from app.config import settings
from app.services import secure_files


def _dir() -> Path:
    return Path(settings.notification_secret_dir) / "approvals"


def _path(request_id: uuid.UUID) -> Path:
    return _dir() / f"{request_id}.json"


def save(request_id: uuid.UUID, secrets: dict) -> None:
    secure_files.write_private(_path(request_id), json.dumps(secrets, sort_keys=True))


def load(request_id: uuid.UUID) -> dict | None:
    path = _path(request_id)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def delete(request_id: uuid.UUID) -> None:
    _path(request_id).unlink(missing_ok=True)


def purge_except(live_ids) -> int:
    """Remove the files of requests that are no longer open or being executed (a request closed by the settings switch, a crash between
    the commit and the delete). Returns how many were removed."""
    keep = {f"{i}.json" for i in live_ids}
    removed = 0
    if _dir().is_dir():
        for path in _dir().glob("*.json"):
            if path.name not in keep:
                path.unlink(missing_ok=True)
                removed += 1
    return removed
