"""State of the cluster comparison per cluster, category and object key (1.44 Phase 2, P2-02; migration 0045).

``status`` is what the comparison last showed for the row: ``equal`` (the same on every node), ``missing``, ``different`` or
``sync_pending``. ``since`` is when the row entered that status without interruption: a ``sync_pending`` row older than the grace period
(setting ``network_sync_grace_hours``) is overdue and alarms (Q7-04). ``all_equal_seen_at`` is when the row was FIRST seen the same on
every node (kept from then on): only a row that has been seen equal can be a deletion on the HA sync source (H-1). Only keys and timestamps are stored, no values.
"""
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class NetworkDriftSeen(Base):
    __tablename__ = "network_drift_seen"

    cluster_name: Mapped[str] = mapped_column(String(128), primary_key=True)
    category: Mapped[str] = mapped_column(String(32), primary_key=True)
    key: Mapped[str] = mapped_column(String(512), primary_key=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    since: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    all_equal_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
