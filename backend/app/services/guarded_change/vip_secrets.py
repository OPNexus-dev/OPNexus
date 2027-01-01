"""CARP passwords of Guarded Change VIP changes (review M5 / B6R-09): never in the database, only for as long as OPNexus still
has to hand them to a firewall. The database keeps the word "<set>" in their place.

One 0600 file per reference in the secret folder of the firewall credentials:
  <operation id>                  until the firewall's guard is armed (it keeps the password for its rollback itself)
  rollout-<rollout id>-<step>     a later step of a sequential rollout, until its operation is created
"""
import json
from pathlib import Path

from app.config import settings
from app.services import secure_files

PLACEHOLDER = "<set>"
_PREFIX = "guarded-change-vip-"


def _path(ref) -> Path:
    return Path(settings.opnsense_secret_dir) / f"{_PREFIX}{ref}.json"


def _vips(change: dict) -> list[tuple[str, dict]]:
    """("", vip) for a single change, (part number, vip) for the parts of a change set."""
    if not isinstance(change, dict):
        return []
    if change.get("type") == "changeset":
        return [(str(i), p["vip"]) for i, p in enumerate(change.get("parts") or [])
                if isinstance(p, dict) and isinstance(p.get("vip"), dict)]
    return [("", change["vip"])] if isinstance(change.get("vip"), dict) else []


def passwords_of(change: dict) -> dict:
    """{part: password} of the real passwords in a change."""
    return {key: vip["password"] for key, vip in _vips(change) if vip.get("password") not in (None, "", PLACEHOLDER)}


def missing(change: dict) -> bool:
    return any(vip.get("password") == PLACEHOLDER for _key, vip in _vips(change))


def save(ref, change: dict) -> None:
    found = passwords_of(change)
    if found:
        secure_files.write_private(_path(ref), json.dumps(found))


def fill(ref, change: dict) -> dict:
    """The change with the stored passwords in place of "<set>" (a copy; unchanged where nothing is stored)."""
    if not missing(change):
        return change
    path = _path(ref)
    stored = json.loads(path.read_text()) if path.exists() else {}

    def filled(part: dict, key: str) -> dict:
        vip = part.get("vip")
        if isinstance(vip, dict) and vip.get("password") == PLACEHOLDER and key in stored:
            return {**part, "vip": {**vip, "password": stored[key]}}
        return part
    if change.get("type") == "changeset":
        return {**change, "parts": [filled(p, str(i)) for i, p in enumerate(change.get("parts") or [])]}
    return filled(change, "")


def delete(ref) -> None:
    _path(ref).unlink(missing_ok=True)


def delete_rollout(rollout_id, steps: int) -> None:
    for i in range(steps):
        delete(f"rollout-{rollout_id}-{i}")
