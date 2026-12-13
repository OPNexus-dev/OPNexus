"""Numbers the name and address sampler measures (1.44 Phase 2, P2-08; migration 0046): how full the DHCP pools are, how many leases a service holds
and what Unbound has answered so far. **Numbers only**: no lease, no address of a client, no MAC address, no host name is ever written here (the
sampler counts the lease rows it reads and drops them, test_sampler_stores_no_lease_field).

``kind``: ``dhcp_pool`` (``key`` = ``kea:<subnet>``, ``dnsmasq:<interface>:<first>-<last>`` or ``isc:<interface>:<first>-<last>`` = the pool as the
configuration names it; ``size`` = addresses in the pool, ``used`` = active leases inside it, both None when it could not be measured),
``dhcp_service`` (``key`` = the service, ``value1`` = active leases of the whole service) and ``dns`` (``key`` = ``unbound``, ``value1`` = queries,
``value2`` = cache hits, both counted since Unbound started). Old rows are removed with the retention of the resource samples. The rows go with their
firewall (foreign key ``ON DELETE CASCADE``).
"""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import BigInteger, DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class NamingSample(Base):
    __tablename__ = "naming_samples"
    __table_args__ = (Index("ix_naming_samples_host_kind_sampled_at", "host_id", "kind", "sampled_at"),
                      # the reads over all firewalls (alarm, metrics) and the pruning ask for a time window only
                      Index("ix_naming_samples_sampled_at", "sampled_at"))

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), nullable=False)
    sampled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    key: Mapped[str] = mapped_column(String(128), nullable=False)
    size: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    used: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    value1: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    value2: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
