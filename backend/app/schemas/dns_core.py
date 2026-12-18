"""Schemas of the DNS core calculation, 1.46 S3-1 and S3-2: who uses this firewall as a DNS server, and the test that it answers.

Read only. The calculation works on what OPNexus already reads (interfaces, the DNS inventory, the DHCP and router advertisement settings, the other
managed firewalls, the newest backup) and states what it does NOT see (`not_seen`, `unread`): it is a list of what the configuration says, never a
guarantee about the clients. Nothing here holds a client address or a MAC address, only networks, interface names, service names and counts.
"""
from datetime import datetime
from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, Field

# The services that hand a DNS server to clients: dnsmasq (DHCPv4, DHCPv6 + router advertisement), Kea (v4, v6), ISC DHCP (v4), radvd.
Source = Literal["dnsmasq", "dnsmasq6", "kea", "kea6", "isc", "radvd"]
# What the clients of that service are told: the firewall itself, another server, the DNS servers of the system (the firewall's own list), nothing, unknown.
Target = Literal["firewall", "other", "system", "none", "unknown"]


class CoreAddress(BaseModel):
    address: str                                            # as the firewall lists it (CIDR); no client address, only the firewall's own
    kind: Literal["static", "dynamic", "vip", "unknown"] = "unknown"
    vhid: Optional[str] = None


class CoreAnswer(BaseModel):
    """A DNS service of this firewall that answers on this interface."""
    service: Literal["unbound", "dnsmasq"]
    port: int


class CoreGives(BaseModel):
    """One service that tells clients of this network to use a DNS server."""
    source: Source
    family: Literal["v4", "v6"]
    target: Target
    automatic: bool = False                                 # no server entered: the firewall decides (its own address while it answers on 53, else the system servers)
    servers: list[str] = Field(default_factory=list)        # the servers entered, addresses only
    active: Optional[bool] = True                           # None = whether the service runs is not known
    detail: str = ""                                        # range, subnet or mode, as shown in the table


class CoreInterface(BaseModel):
    identifier: str
    label: str
    addresses: list[CoreAddress] = Field(default_factory=list)
    answers: list[CoreAnswer] = Field(default_factory=list)       # who answers on port 53 here, by the configuration
    other_ports: list[CoreAnswer] = Field(default_factory=list)   # a DNS service that listens here but not on 53
    gives: list[CoreGives] = Field(default_factory=list)
    dhcp_excluded: bool = False                                   # dnsmasq: no DHCP, RA and TFTP on this interface (`dhcp.no_interface`)
    told_but_unserved: bool = False                               # clients are told to use the firewall (or not told at all) while nothing answers on 53 here


class CoreUnbound(BaseModel):
    enabled: bool
    port: int
    interfaces: list[str] = Field(default_factory=list)           # empty = all
    outgoing_interfaces: Optional[list[str]] = None               # None = not read yet


class CoreDnsmasq(BaseModel):
    enabled: bool
    port: Optional[int] = None                                    # as entered (empty = 53)
    dns_port: int                                                 # the port dnsmasq answers DNS on: 53 when empty, 0 = no DNS. Shown only: OPNsense computes it, it is no switch
    interfaces: Optional[list[str]] = None                        # None = not read yet; empty = all
    no_dhcp_interfaces: Optional[list[str]] = None


class CoreLoopbackForward(BaseModel):
    """A forward of Unbound or a domain override of dnsmasq that points at this firewall itself (loopback or one of its own addresses) and who answers at that port."""
    origin: Literal["unbound", "dnsmasq"] = "unbound"
    domain: str = ""
    server: str
    port: int
    served_by: Literal["unbound", "dnsmasq", "nobody"]


class CoreOtherFirewall(BaseModel):
    host_id: UUID
    host_name: str
    partner: bool = False                                         # a node of the same cluster
    via: Literal["forward", "dot", "system"]                     # how it points here: an Unbound forward, DNS over TLS, its system DNS list
    domain: str = ""                                              # the forward's domain ("" = every name)
    address: str                                                  # the address of THIS firewall it uses
    port: Optional[int] = None
    answered: Optional[bool] = None                               # does this firewall answer on that port at that address, by the configuration
    as_of: Optional[datetime] = None                              # when that firewall's data was read


class CoreSelf(BaseModel):
    """The firewall's own name resolution, from its newest backup."""
    source: Literal["backup", "none", "unreadable"] = "none"
    backup_at: Optional[datetime] = None
    local_resolver_first: Optional[bool] = None                   # 127.0.0.1 leads the resolver list while a service answers on 53 (`dnslocalhost` not set)
    system_servers: list[str] = Field(default_factory=list)       # the DNS servers entered under System > Settings > General
    hostname: str = ""
    domain: str = ""


class CoreOpnexus(BaseModel):
    """How OPNexus reaches this firewall and whether that touches its DNS."""
    by_name: bool = False                                         # base_url holds a name, not an address
    name: str = ""
    name_is_local: Optional[bool] = None                          # the firewall holds local data for that name (override or its own name)
    source_address: Optional[str] = None                          # the address the firewall sees OPNexus come from (None = not told)
    source_network_interface: Optional[str] = None                # the interface whose network holds that address
    source_network_told_firewall: Optional[bool] = None           # clients of that network are told to use this firewall as DNS


class CoreCounts(BaseModel):
    interfaces: int = 0                                           # interfaces looked at
    told_firewall: int = 0                                        # interfaces where some service tells clients to use this firewall
    answering: int = 0                                            # interfaces where something answers on 53
    told_but_unserved: int = 0
    other_firewalls: int = 0


class DnsCoreUsage(BaseModel):
    host_id: UUID
    host_name: str
    generated_at: datetime
    inventory_at: Optional[datetime] = None                       # when the DNS inventory (cached) was read
    unbound: Optional[CoreUnbound] = None                         # None = not readable
    dnsmasq: Optional[CoreDnsmasq] = None
    interfaces: list[CoreInterface] = Field(default_factory=list)
    loopback_answers: list[CoreAnswer] = Field(default_factory=list)
    loopback_forwards: list[CoreLoopbackForward] = Field(default_factory=list)
    others: list[CoreOtherFirewall] = Field(default_factory=list)
    others_unread: int = 0                                        # enabled firewalls whose DNS data OPNexus has not read yet: they may use this one as well
    firewall_self: CoreSelf = Field(default_factory=CoreSelf)
    opnexus: CoreOpnexus = Field(default_factory=CoreOpnexus)
    counts: CoreCounts = Field(default_factory=CoreCounts)
    # Parts that should have been read and could not (codes): "dns", "dns_settings", "dns_dnsmasq", "dnsmasq_options", "dnsmasq_domains", "own_address", "dhcp_services", "isc", "others", "ra", "kea6",
    # and the sections of the network read that failed: "kea_subnets", "dhcp_ranges", "vips", "dns_forwards".
    unread: list[str] = Field(default_factory=list)
    # What the calculation does not look at by design (codes), always shown, so that it is not read as a guarantee.
    not_seen: list[str] = Field(default_factory=list)


# ── S3-2: the test that the firewall answers DNS ──────────────────────────────────────────────────────────────────────

ProbeResult = Literal["answered", "no_answer", "not_checked"]


class CoreProbeTarget(BaseModel):
    address: str                                                  # the firewall's own address that was asked (127.0.0.1 or an interface address)
    label: str = ""                                               # the interface the address belongs to ("" = loopback)
    result: ProbeResult
    has_record: Optional[bool] = None                             # the answer held a record for the name (None = no answer)
    milliseconds: Optional[int] = None
    message: str = ""                                             # the firewall's own error text for "no answer" (cut)


class CoreProbe(BaseModel):
    host_id: UUID
    host_name: str
    name: str = ""                                                # the name that was looked up (one that belongs to the firewall), "" = none known
    name_source: Literal["own", "override", "none"] = "none"
    targets: list[CoreProbeTarget] = Field(default_factory=list)
    performed_at: datetime
    reason: Optional[Literal["no_name", "forbidden", "unreadable"]] = None   # nothing was asked, and why
