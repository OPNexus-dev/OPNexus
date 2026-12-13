"""Schemas of the name and address sampler (1.44 Phase 2, P2-08): what `GET /hosts/{id}/dhcp/usage` and `/dns/usage` answer. Numbers only."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class PoolUsagePoint(BaseModel):
    at: datetime                 # start of the 15-minute bucket
    used: int | None = None
    size: int | None = None


class PoolUsage(BaseModel):
    service: Literal["kea", "dnsmasq", "isc"]
    key: str                     # "kea:198.51.100.0/24", "dnsmasq:lan:198.51.100.41-198.51.100.245", "isc:lan:192.0.2.100-192.0.2.199"
    size: int | None = None      # addresses in the pool; None = not measurable (IPv6 or constructor range of dnsmasq)
    used: int | None = None      # active leases inside the pool; None = not counted this round (the service did not answer, too many leases)
    percent: float | None = None
    sampled_at: datetime
    over_threshold: bool = False
    history: list[PoolUsagePoint] = []


class DhcpUsage(BaseModel):
    host_id: str
    sampler_enabled: bool        # setting `naming_sampler_enabled`
    threshold_percent: int       # setting `dhcp_pool_alarm_percent`: the alarm opens above this and closes five points below
    sampled_at: datetime | None = None
    fresh: bool = False          # the newest sample is not older than 15 minutes
    pools: list[PoolUsage] = []
    leases_active: dict[str, int] = {}     # service -> active leases of the whole service (not only inside a pool)


class DnsUsagePoint(BaseModel):
    at: datetime
    queries: int | None = None             # queries answered in this bucket (difference of the counter; None after a restart of Unbound)
    hit_ratio: float | None = None         # share of cache hits in this bucket, 0..1


class DnsUsage(BaseModel):
    host_id: str
    sampler_enabled: bool
    sampled_at: datetime | None = None
    fresh: bool = False
    queries_total: int | None = None       # since Unbound started
    cache_hits_total: int | None = None
    hit_ratio: float | None = None
    points: list[DnsUsagePoint] = []
