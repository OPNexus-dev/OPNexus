"""Schemas of the address overview (1.44 Phase 2, P2-11). Configuration data from the caches; lease rows only in `AddressLeaseHit`, which is never stored."""
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.dhcp import NetLease

AddressSource = Literal["interface", "vip", "kea_reservation", "dnsmasq_host", "isc_staticmap", "dns_override", "nat_target", "firewall"]


class AddressHit(BaseModel):
    address: str                       # one IP address, no prefix length
    mac: str | None = None             # only for a caller with `hosts.leases`
    name: str                          # host name / label of the object; "" when it has none
    description: str = ""
    host_id: str | None = None         # None for central objects (NAT targets)
    host_name: str | None = None
    source: AddressSource
    object_ref: str = ""               # uuid or identifier of the object; for a NAT target "port-forward:<id>" or "one-to-one:<id>"; for the jump to its page


class AddressSourceInfo(BaseModel):
    """How fresh the data of one firewall is: no firewall is asked for a search."""
    host_id: str
    host_name: str
    fetched_at: str | None = None      # ISO time of the last successful read of the DHCP cache; None = never read
    isc_state: str = "none"            # see HostDhcpData.isc_state
    isc_backup_at: str | None = None
    error: str | None = None


class AddressSearch(BaseModel):
    hits: list[AddressHit]
    truncated: bool = False
    # False: the caller lacks `hosts.leases` (no MAC address, no ISC assignment, no search by MAC address) - the page says so.
    personal_data_included: bool
    sources: list[AddressSourceInfo] = []


class AddressLeaseHit(BaseModel):
    host_id: str
    host_name: str
    lease: NetLease


class AddressLeaseSearch(BaseModel):
    hits: list[AddressLeaseHit]
    truncated: bool = False
    # Names of firewalls that were not read: "unavailable" (switched off, or could not answer) and "throttled" (read a moment ago).
    unavailable: list[str] = []
    throttled: list[str] = []


class AddressConflict(BaseModel):
    """A hint, never a verdict. `params` holds addresses, firewall and cluster names, numbers and (for a name collision) the DNS name; never a MAC address."""
    id: Literal["addr.same_ip_two_macs_in_cluster", "addr.same_ip_two_macs_on_firewall", "addr.dhcp_two_servers_same_net", "addr.reservation_is_firewall_address", "dns.name_collision"]
    severity: Literal["warning", "info"] = "warning"
    host_ids: list[str] = []
    params: dict = Field(default_factory=dict)


class AddressConflicts(BaseModel):
    conflicts: list[AddressConflict]
    personal_data_included: bool
    sources: list[AddressSourceInfo] = []


class FreeAddresses(BaseModel):
    subnet: str
    addresses: list[str]
    # How far the answer is complete: "config_only" (leases not considered: the caller has no hosts.leases), "with_leases", "leases_throttled",
    # "leases_unavailable" (the leases could not be read: configuration only).
    basis: Literal["config_only", "with_leases", "leases_throttled", "leases_unavailable"]
    fetched_at: str | None = None
    # The firewalls whose configuration (and, with hosts.leases, leases) went into the answer: network-wide search only.
    hosts: list[str] = []


class KnownNetwork(BaseModel):
    """A network some firewall has an interface in: `network` as CIDR, `hosts` the names of the firewalls that have one there."""
    network: str
    hosts: list[str]
    # True when every interface in this network is a WAN interface: the firewalls know only their own addresses there, not the devices in the network.
    wan: bool = False


class KnownNetworks(BaseModel):
    networks: list[KnownNetwork]
