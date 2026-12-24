"""The rule-set download plan of an IDS/IPS profile (1.47 B-3b, design 3.10): WHEN each firewall fetches its rule updates, and the token the sources need.

The plan is the profile's ``schedule``::

    {"enabled": true, "hour": 3, "minute": 30, "stagger_minutes": 7, "canary_earlier_hours": 2, "token_property": "<name of the property the source defines>"}

An empty schedule means "the profile does not manage the update job": the firewall keeps whatever it has. Otherwise every firewall gets its OWN time out of the base time, so
that many firewalls do not fetch the same sets from the same source in the same minute (network load of the site, load of the source): firewall number *n* (by name) fetches
``n * stagger_minutes`` after the base time, and the firewalls of the first wave (the canary) fetch ``canary_earlier_hours`` EARLIER, so a bad rule set shows on them a day
before it reaches the others.

The token is a secret: it lives in a 0600 file next to the other delivery secrets (``notification_secret_store``), never in the database, a log, an audit entry, an error or an
answer. The rest of OPNexus only ever sees whether one is set and its sha256 digest (to find out whether a firewall already holds it).
"""
from __future__ import annotations

import hashlib
import re
import uuid
from typing import Any

from app.services import notification_secret_store

DAY = 24 * 60
PROPERTY_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,80}\Z")
BYTES_PER_RUN = 7 * 1024 * 1024                  # the order of magnitude of the default sets (ET open + abuse.ch); only for the estimate shown to a person


# ── the schedule ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def managed(schedule: dict | None) -> bool:
    return bool(schedule) and isinstance(schedule, dict) and schedule.get("hour") is not None


def canary_ids(profile) -> set[str]:
    """The firewalls of the first wave when the profile has waves (more than one): they fetch earlier. Groups of the wave are resolved by the caller's ``effective_hosts``."""
    waves = [w for w in (getattr(profile, "waves", None) or []) if isinstance(w, dict)]
    if len(waves) < 2:
        return set()
    first = waves[0]
    ids = {str(i) for i in first.get("host_ids") or []}
    group_ids = {str(i) for i in first.get("group_ids") or []}
    if group_ids:
        for group in getattr(profile, "groups", None) or []:
            if str(group.id) in group_ids:
                ids |= {str(h.id) for h in group.hosts}
    return ids


def times(schedule: dict, hosts: list[tuple[str, str]], canary: set[str] | None = None) -> dict[str, dict]:
    """``hosts``: (id, name) of every target. Returns ``{host id: {"enabled", "hour", "minute"}}``. Deterministic (the order is the name)."""
    base = int(schedule["hour"]) * 60 + int(schedule.get("minute") or 0)
    stagger = int(schedule.get("stagger_minutes") or 0)
    earlier = int(schedule.get("canary_earlier_hours") or 0) * 60
    out: dict[str, dict] = {}
    for index, (host_id, _name) in enumerate(sorted(hosts, key=lambda h: (h[1], h[0]))):
        at = base + index * stagger - (earlier if canary and host_id in canary else 0)
        at %= DAY
        out[host_id] = {"enabled": bool(schedule.get("enabled", True)), "hour": at // 60, "minute": at % 60}
    return out


def for_host(profile, host, targets: list | None = None) -> dict | None:
    """The schedule one firewall gets (``{"enabled", "hour", "minute"}``) or None when the profile does not manage it. ``targets``: the hosts of the profile (default: the
    effective hosts when the relations are loaded, else only this host)."""
    schedule = getattr(profile, "schedule", None)
    if not managed(schedule):
        return None
    if targets is None:
        from sqlalchemy import inspect
        from app.services.policy_service import effective_hosts
        loaded = not ({"targets", "groups"} & set(inspect(profile).unloaded))
        targets = [h for h in effective_hosts(profile) if h.enabled] if loaded else []
    pairs = {str(h.id): h.name for h in targets}
    pairs.setdefault(str(host.id), host.name)
    return times(schedule, list(pairs.items()), canary_ids(profile))[str(host.id)]


def plan_rows(profile, targets: list) -> list[dict]:
    """What the person sees before the roll-out: when which firewall fetches, plus the order of magnitude of what the site downloads per run."""
    schedule = getattr(profile, "schedule", None)
    if not managed(schedule):
        return []
    at = times(schedule, [(str(h.id), h.name) for h in targets], canary_ids(profile))
    canary = canary_ids(profile)
    return [{"host_id": str(h.id), "host_name": h.name, "canary": str(h.id) in canary, **at[str(h.id)]} for h in sorted(targets, key=lambda h: (h.name, str(h.id)))]


def estimate_bytes(rows: list[dict], sets: int) -> int:
    return len(rows) * max(sets, 1) * BYTES_PER_RUN // 2 if rows else 0


# ── the token (a secret) ───────────────────────────────────────────────────────────────────────────────────────────────────────────

def _name(profile_id: uuid.UUID | str) -> str:
    return f"ids-token-{profile_id}"


def save_token(profile_id: uuid.UUID | str, token: str) -> None:
    notification_secret_store.save_secret(_name(profile_id), token)


def read_token(profile_id: uuid.UUID | str) -> str | None:
    return notification_secret_store.read_secret(_name(profile_id)) or None


def delete_token(profile_id: uuid.UUID | str) -> None:
    notification_secret_store.delete_secret(_name(profile_id))


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def token_digests(profile) -> dict[str, str]:
    """``{property name: sha256}`` of the token the profile wants on its firewalls (empty: no token or no property named). Never the value."""
    schedule = getattr(profile, "schedule", None) or {}
    name = str(schedule.get("token_property") or "")
    if not name or not getattr(profile, "token_set", False):
        return {}
    token = read_token(profile.id)
    return {name: digest(token)} if token else {}


def validate(schedule: Any) -> dict:
    """The stored shape of the schedule; raises ValueError(field) for the first bad field. Empty stays empty (not managed)."""
    if schedule in (None, {}, ""):
        return {}
    if not isinstance(schedule, dict):
        raise ValueError("schedule")

    def number(key: str, low: int, high: int, default: int | None = None) -> int:
        value = schedule.get(key, default)
        if isinstance(value, bool) or value is None or str(value).strip() == "" or not str(value).strip().lstrip("-").isdigit():
            raise ValueError(f"schedule.{key}")
        value = int(str(value).strip())
        if not low <= value <= high:
            raise ValueError(f"schedule.{key}")
        return value

    unknown = set(schedule) - {"enabled", "hour", "minute", "stagger_minutes", "canary_earlier_hours", "token_property"}
    if unknown:
        raise ValueError(f"schedule.{sorted(unknown)[0]}")
    enabled = schedule.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError("schedule.enabled")
    out = {"enabled": enabled, "hour": number("hour", 0, 23), "minute": number("minute", 0, 59, 0), "stagger_minutes": number("stagger_minutes", 0, 120, 0),
           "canary_earlier_hours": number("canary_earlier_hours", 0, 12, 0)}
    prop = str(schedule.get("token_property") or "").strip()
    if prop:
        if not PROPERTY_RE.match(prop):
            raise ValueError("schedule.token_property")
        out["token_property"] = prop
    return out
