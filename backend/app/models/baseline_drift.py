"""The result of the nightly comparison of a firewall's configuration baseline with its newest backup (1.47, A-4, migration 0056).

One row per firewall. It is a cache of the last comparison and the memory of the alarm (``generation``), not a history: the audit trail and the alarm
list keep the history. **It holds no value, no name and no path with an item key**: only the state, the level, counts, fingerprints and at most three
generalised paths per area (``baseline_compare.summarize``). The rows go with their firewall.

``state``      clean | drift | no_baseline | no_backup | stale | baseline_integrity | error | disabled
``code``       what is behind ``error`` (newest_invalid, timeout, too_large, internal) or ``baseline_integrity`` (missing, hash_mismatch, invalid)
``generation`` grows only when a deviation shows up that the previous state did not have: one alarm per firewall and generation, no repetition every night
``sections``   [{area, severity, changed, added, removed, reordered, rekeyed, suppressed, truncated, expected, fp, paths, via_sync, partner_equal}]
``section_fps`` {area: fingerprint} of the areas that count (also kept for the comparison with the HA partner)
``alerted``    {area: fingerprint} of what the current alarm stands for (the memory the generation is compared against)
``ha``         {"partner": name} of the other node of an HA pair (None for a single firewall)
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class BaselineDriftState(Base):
    __tablename__ = "baseline_drift_state"

    host_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), primary_key=True)
    baseline_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), ForeignKey("config_baselines.id", ondelete="SET NULL"), nullable=True)
    compared_snapshot_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    compared_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    state: Mapped[str] = mapped_column(String(24), nullable=False)
    code: Mapped[str | None] = mapped_column(String(32), nullable=True)
    severity: Mapped[str | None] = mapped_column(String(8), nullable=True)
    generation: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    fingerprint: Mapped[str | None] = mapped_column(String(32), nullable=True)
    section_fps: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    alerted: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    sections: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    unknown_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ruleset_version: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sync_source: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    ha: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_now, onupdate=_now)
