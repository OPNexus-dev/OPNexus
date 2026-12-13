"""Cached network inventory per firewall and area (1.44, plan DNS-A2).

One table for every area: ``area = "dns"`` (services/dns_inventory.py, refreshed by the leader job and by a click on "Update now") and, since 1.44
Phase 2 (P2-07), ``area = "dhcp"`` (services/dhcp_inventory.py: the DHCP configuration incl. reservations and ISC assignments, which carry MAC
addresses; leases never). The JSON is the whitelisted result of a read, never the raw answer of the firewall. The row is removed together with its host.
"""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, DateTime, ForeignKey, String
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class NetworkInventory(Base):
    __tablename__ = "network_inventory"

    host_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), primary_key=True)
    area: Mapped[str] = mapped_column(String(16), primary_key=True)
    data: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    # When the data was read. A failed attempt leaves it (and the data) as it was and only sets `error`; None = never read successfully.
    fetched_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
