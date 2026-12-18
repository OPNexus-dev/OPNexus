"""Schemas of the DHCP strand, 1.44 (R31). WP-11: the active DHCP service; WP-14: leases and the ISC configuration; WP-16: the check catalogue.

New DNS/DHCP schemas go here and in schemas/dns.py, not into schemas/network.py (plan 1.44, section 3.1).
"""
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.network import NetDhcpHost, NetDhcpRange, NetInterface, NetKeaReservation, NetKeaSubnet, NetVip


class DhcpServiceState(BaseModel):
    # None = could not be read (older firewall, missing privilege, error): never shown as "no".
    installed: bool | None
    enabled: bool | None
    running: bool | None
    interfaces: list[str] = []


class DhcpServices(BaseModel):
    # The one active service; "mixed" = more than one is active, "none" = none, "unknown" = a part was unreadable and none is active for sure.
    backend: Literal["dnsmasq", "kea", "isc", "mixed", "none", "unknown"]
    dnsmasq: DhcpServiceState
    kea: DhcpServiceState
    isc: DhcpServiceState
    # The parts that could not be read ("dnsmasq", "kea", "isc", "services").
    unavailable: list[str] = []


# ── WP-14: leases (personal data) and the ISC configuration, read only ───────────────────────────────────────────────
# MAC addresses and host names are personal data: these models are what the routes hand through, never what is stored. The route that
# returns a LeaseList needs the permission `hosts.leases`; the models carry only whitelisted fields (see services/dhcp_leases.py).
class NetLease(BaseModel):
    backend: Literal["dnsmasq", "kea", "isc"]
    interface: str            # the interface's description as OPNsense shows it ("LAN"), else its name; "" when unknown
    address: str
    mac: str                  # lower case "aa:bb:cc:dd:ee:ff"; "" when the lease has none or an unusual one
    vendor: str               # `mac_info` (dnsmasq, Kea) or `man` (ISC), as OPNsense resolves it
    hostname: str
    expires_at: datetime | None   # None = unknown or no expiry
    kind: Literal["dynamic", "static"]
    online: bool | None       # only ISC knows (ARP); None for the others
    # The uuid of the matching reservation. Not filled in 1.44 (the lease answers carry no uuid; WP-18 needs it for "take over a lease").
    reservation_ref: str | None = None
    # False: an ISC row that is only a static assignment of the configuration (type static, no `binding`: no lease behind it, live 1.44 L-A1).
    # Such a row is shown, but it is no active lease: it is not counted (pool use, metric) and holds no address (checks). Not part of any answer.
    held: bool = Field(default=True, exclude=True)


class LeaseList(BaseModel):
    rows: list[NetLease]
    # Plain numbers: "total" (rows the services returned), "shown" (rows in this answer), "truncated" (1 = cut at the row limit),
    # "skipped" (rows that could not be read and were dropped), "inactive" (rows that are no lease and not listed: Kea leases that
    # are not active, ISC static assignments without an address).
    stats: dict[str, int]
    # The services that were asked and could not answer ("dnsmasq", "kea", "isc"), or whose state is unknown. Never an error text.
    unavailable: list[str] = []


class IscOptions(BaseModel):
    """The option keys an ISC interface, pool or static assignment can carry (plugin `services_dhcp.php`, `services_dhcp_edit.php`; read from the
    source, UNCHECKED against a live ISC). Plain strings, "" = not set. Never a key or any other secret."""
    gateway: str = ""                 # an address, "none" (send no router) or ""
    domain: str = ""
    domainsearchlist: str = ""        # the raw text: ISC accepts blanks and semicolons as separators
    defaultleasetime: str = ""
    maxleasetime: str = ""
    dnsserver: list[str] = []
    ntpserver: list[str] = []
    winsserver: list[str] = []
    tftp: str = ""                    # DHCP option 66 (tftp-server-name)
    bootfilename: str = ""            # DHCP option 67 (bootfile-name)
    nextserver: str = ""              # BOOTP next-server
    filename: str = ""
    filename32: str = ""
    filename64: str = ""
    filename32arm: str = ""
    filename64arm: str = ""
    filenameipxe: str = ""
    rootpath: str = ""                # DHCP option 17
    ldap: str = ""                    # DHCP option 95
    wpad: str = ""                    # a flag ("yes"): what ISC sends for it is not in the file
    interface_mtu: str = ""           # DHCP option 26
    ddnsdomain: str = ""              # only an assignment carries its own (static assignments)


class IscPool(BaseModel):
    range_from: str = ""
    range_to: str = ""
    opts: IscOptions = Field(default_factory=IscOptions)
    # A pool form can carry more than options (MAC allow/deny lists, DDNS, "deny unknown"): True when any of it is set. The migration cannot keep it.
    other_settings: bool = False
    # "Deny unknown clients" or a MAC allow/deny list on the pool: the clients that may use it are limited (an access control Kea cannot take over).
    access_control: bool = False


class IscNumberOption(BaseModel):
    number: str
    type: str
    value: str


class IscStaticMap(BaseModel):
    mac: str
    ipaddr: str
    hostname: str
    description: str
    own_dns: bool             # the assignment names its own DNS server
    # ── only for the migration report (P2-13): never in an API answer (`exclude`), the overview and the checks do not need them
    cid: str = Field(default="", exclude=True)                 # client identifier
    arp_static: bool = Field(default=False, exclude=True)      # "static ARP entry"
    opts: IscOptions = Field(default_factory=IscOptions, exclude=True)


class IscInterface(BaseModel):
    if_: str                  # the key of the interface in config.xml (lan, opt1, ...)
    enabled: bool
    range_from: str
    range_to: str
    default_lease: int | None
    max_lease: int | None
    domain: str
    dns_servers: list[str]
    gateway: str
    staticmaps: list[IscStaticMap]
    # ── only for the migration report (P2-13), `exclude`: not part of any API answer. Whitelisted fields only; the keys of DDNS and OMAPI are never read.
    label: str = Field(default="", exclude=True)               # the interface's description (config.xml `<interfaces>`), else the DHCP one
    net_ip: str = Field(default="", exclude=True)              # static IPv4 address of the interface ("" when it has none: DHCP, PPPoE, none)
    net_prefix: int | None = Field(default=None, exclude=True)
    opts: IscOptions = Field(default_factory=IscOptions, exclude=True)
    pools: list[IscPool] = Field(default_factory=list, exclude=True)
    numberoptions: list[IscNumberOption] = Field(default_factory=list, exclude=True)
    denyunknown: bool = Field(default=False, exclude=True)
    ignoreuids: bool = Field(default=False, exclude=True)
    staticarp: bool = Field(default=False, exclude=True)
    mac_filter: bool = Field(default=False, exclude=True)      # `mac_allow` or `mac_deny` set (the lists themselves are not read)
    minsecs: str = Field(default="", exclude=True)
    netmask: str = Field(default="", exclude=True)
    failover: bool = Field(default=False, exclude=True)        # `failover_peerip` set (the peer's address is not read)
    ddns_enabled: bool = Field(default=False, exclude=True)
    ddns_domain: str = Field(default="", exclude=True)
    ddns_primary: str = Field(default="", exclude=True)
    ddns_keyname: str = Field(default="", exclude=True)        # the NAME of the key, never the key
    ddns_algorithm: str = Field(default="", exclude=True)
    omapi: bool = Field(default=False, exclude=True)           # an `omapi*` element exists (never its content)
    iface_off: bool = Field(default=False, exclude=True)       # the interface itself is switched off in `<interfaces>` (H5): its ISC checkbox does nothing
    netboot: bool = Field(default=False, exclude=True)         # "enable network booting": only then ISC sends next-server, filename* and rootpath
    truncated: list[str] = Field(default_factory=list, exclude=True)   # "pools", "numberoptions", "staticmaps": a limit cut the list


class IscConfig(BaseModel):
    interfaces: list[IscInterface]
    # True when the caller lacks `hosts.leases`: the static assignments (MAC addresses, names) were left out, the ranges are shown.
    staticmaps_hidden: bool = False


# ── P2-09: Kea high availability, read only. Only whitelisted fields; the HA settings of Kea carry no secret, but the peer URL could carry
# credentials or a path, so it is cut down to host and port (never the user info, never the path). ──
class KeaPeer(BaseModel):
    name: str
    role: str                 # "primary" | "standby" as OPNsense answers; anything else is kept as text and fails the role check
    url_host: str             # host (address or name) of the peer URL, "" when the URL cannot be read
    url_port: int | None = None


class KeaStoredPeer(KeaPeer):
    """A peer row that is stored on a firewall whose HA is OFF (left over from an earlier setup, F-1 of live test K1). With the `uuid` so that the setup assistant can
    change it instead of adding a second one. Not part of any comparison between nodes."""
    uuid: str = ""


class KeaHa(BaseModel):
    enabled: bool
    # The name this node uses in the HA pair: `this_server_name`, or the host name of the firewall when it is empty (OPNsense shows that one
    # under `%this_server_name`). `explicit_name` False = the field is empty and the fallback is in use.
    this_server_name_effective: str
    explicit_name: bool
    peers: list[KeaPeer] = []
    # F-1 (1.45.1): the peer rows stored while HA is OFF (`peers` stays empty then: nothing is checked or compared with them). None = not asked for or not readable.
    stored_peers: list[KeaStoredPeer] | None = None
    # H6 (1.45): what the firewall says about the Control Agent and the Kea service (two more reads, `kea/ctrl_agent/get`, `kea/service/status`).
    # Not readable = "" / None: never a value that looks like "no problem". `kea_state`: "running", "stopped", "disabled" or "" (unknown).
    ctrl_host: str = ""
    ctrl_port: int | None = None
    ctrl_enabled: bool | None = None
    kea_state: str = ""


class DhcpOverview(BaseModel):
    host_id: str
    services: DhcpServices
    # WP-14: the ISC configuration, only when ISC is installed. `isc_status`: "none" (not installed or unknown), "ok", "throttled" (the
    # configuration was read less than 15 s ago: ask again in a moment), "unavailable" (could not be read or parsed).
    isc: IscConfig | None = None
    isc_status: Literal["none", "ok", "throttled", "unavailable"] = "none"
    # P2-09: the Kea HA settings; None = Kea is not installed or the settings could not be read (see `kea_ha_status`).
    kea_ha: KeaHa | None = None
    kea_ha_status: Literal["none", "ok", "unavailable"] = "none"


# ── WP-16: the check catalogue ───────────────────────────────────────────────────────────────────────────────────────
class DhcpFinding(BaseModel):
    """One check, same shape as the findings of the security posture. `passed`: True = nothing found, False = found, None = could not be
    decided (`params.reason` says why). `params` holds numbers, ids and addresses of configuration objects, never a lease, a MAC address
    or a name."""
    id: str
    severity: Literal["error", "warning", "info"]
    passed: bool | None
    params: dict[str, Any] = Field(default_factory=dict)


class DhcpChecks(BaseModel):
    host_id: str
    findings: list[DhcpFinding]
    backend: str
    # "none" (no ISC plugin), "ok", "throttled" (read a moment ago), "unavailable" (could not be read or parsed): the ISC checks need "ok".
    isc_status: Literal["none", "ok", "throttled", "unavailable"] = "none"
    # Sections of the firewall that could not be read (HostNetwork.unavailable, narrowed to the DHCP ones, plus "isc").
    unavailable: list[str] = []
    # P2-09: the checks of the Kea HA settings of this node (ids `kea_ha.*`), empty unless Kea HA is switched on here. Kept apart from
    # `findings` so the catalogue above keeps its fixed list; the DHCP page shows them in its own card (`GET /hosts/{id}/dhcp/ha`).
    kea_ha_findings: list[DhcpFinding] = []


class KeaSavedBatch(BaseModel):
    """A batch of this firewall that was saved with ``defer_apply`` and not applied yet (1.45 rc2, F-A): its rows are in the configuration, Kea does not run them."""
    batch_id: str
    saved_at: datetime
    label: str = ""


class KeaHaNode(BaseModel):
    """Answer of `GET /hosts/{id}/dhcp/ha` (P2-09): the Kea HA settings of one node and the checks that need this node only. `saved_batch`: a saved, not yet
    applied batch (the configuration shows "HA on" before Kea runs it); None when there is none."""
    host_id: str
    status: Literal["none", "ok", "unavailable"]
    kea_ha: KeaHa | None = None
    findings: list[DhcpFinding] = []
    saved_batch: KeaSavedBatch | None = None


class KeaHaClusterNode(BaseModel):
    host_id: str
    host_name: str
    status: Literal["none", "ok", "unavailable"]
    kea_ha: KeaHa | None = None
    saved_batch: KeaSavedBatch | None = None   # the node has a saved, not applied batch: its HA settings may not run yet


class KeaHaCluster(BaseModel):
    """Answer of `GET /clusters/{cluster_name}/dhcp/ha` (P2-09): the Kea HA settings of the nodes of one cluster compared."""
    cluster_name: str
    nodes: list[KeaHaClusterNode]
    compared: list[str] = []        # names of the nodes whose Kea HA settings were read
    unreachable: list[str] = []     # names of the nodes that did not answer
    findings: list[DhcpFinding] = []


# ── P2-10: inventory of the DHCP-related services OPNexus does not manage (read only; whitelisted fields, no secret) ──
SectionStatus = Literal["ok", "unavailable"]


class MoreRa(BaseModel):
    enabled: bool
    interface: str
    mode: str = ""
    rdnss: str = ""
    dnssl: str = ""
    preference: str = ""
    min_interval: str = ""
    max_interval: str = ""


class MoreRaSection(BaseModel):
    status: SectionStatus
    rows: list[MoreRa] = []


class MoreRelay(BaseModel):
    enabled: bool
    interface: str
    destination: str = ""
    agent_info: bool = False


class MoreRelayDest(BaseModel):
    name: str
    servers: list[str] = []


class MoreRelaySection(BaseModel):
    status: SectionStatus
    rows: list[MoreRelay] = []
    destinations: list[MoreRelayDest] = []


class MoreDdnsZone(BaseModel):
    """The DDNS target of a Kea subnet. The TSIG key (name, algorithm, secret) is never part of it."""
    forward_zone: str = ""
    reverse_zone: str = ""
    dns_server: str = ""
    dns_port: int | None = None


class MoreKeaV6Subnet(BaseModel):
    subnet: str
    pools: str = ""
    interface: str = ""
    description: str = ""
    ddns: MoreDdnsZone | None = None


class MoreKeaV6Section(BaseModel):
    status: SectionStatus
    enabled: bool | None = None
    interfaces: list[str] = []
    subnets: list[MoreKeaV6Subnet] = []


class MoreDdnsSection(BaseModel):
    """The Kea DHCP-DDNS daemon (`kea-dhcp-ddns`): on or off and where the DHCP servers send their updates. No key."""
    status: SectionStatus
    enabled: bool | None = None
    server_ip: str = ""
    server_port: int | None = None


class MoreV4Ddns(BaseModel):
    subnet: str
    ddns: MoreDdnsZone


class MoreV4DdnsSection(BaseModel):
    status: SectionStatus
    rows: list[MoreV4Ddns] = []


class MoreDnsmasqRa(BaseModel):
    interface: str = ""
    start_addr: str = ""
    end_addr: str = ""
    constructor: str = ""
    mode: str = ""
    prefix_len: str = ""
    ra_mode: str = ""


class MoreDnsmasqRaSection(BaseModel):
    status: SectionStatus
    rows: list[MoreDnsmasqRa] = []


class DhcpMore(BaseModel):
    """Answer of `GET /hosts/{host_id}/dhcp/more` (P2-10). Every section has its own status; one that cannot be read does not hide the others."""
    host_id: str
    ra: MoreRaSection
    relay: MoreRelaySection
    kea_v6: MoreKeaV6Section
    kea_ddns: MoreDdnsSection
    kea_v4_ddns: MoreV4DdnsSection
    dnsmasq_ra: MoreDnsmasqRaSection


class DhcpInventory(BaseModel):
    """What `dhcp_checks.evaluate` looks at: the configuration of the three services, the networks and addresses of the firewall, and the
    state of the services. Built from `HostNetwork` by `dhcp_checks.build_inventory`; the checks never read anything themselves."""
    services: DhcpServices | None = None            # None = detection failed: no object is taken as switched off
    interfaces: list[NetInterface] = []
    vips: list[NetVip] = []
    dhcp_hosts: list[NetDhcpHost] = []
    dhcp_ranges: list[NetDhcpRange] = []
    kea_subnets: list[NetKeaSubnet] = []
    kea_reservations: list[NetKeaReservation] = []
    isc: IscConfig | None = None
    isc_status: Literal["none", "ok", "throttled", "unavailable"] = "none"
    unavailable: list[str] = []
    # False (the safe default): the static assignments of ISC are personal data and the caller lacks `hosts.leases`, so a finding names
    # the interface only, not the address.
    show_isc_assignments: bool = False


# ── 1.44 Phase 2, P2-07: what OPNexus keeps of the DHCP side of a firewall (services/dhcp_inventory.py, table network_inventory, area "dhcp") ──
# Configuration only, every text cleaned and cut (text_clean). NO lease: no expiry, no client id, no state of a lease. Reservations and static
# assignments carry MAC addresses and names (as they do on the network pages): who gets them out again is decided by the route that reads them
# (the address overview shows a MAC address and any ISC assignment only with `hosts.leases`).
class DhcpCacheInterface(BaseModel):
    identifier: str           # "lan", "opt1"; "" when unassigned
    device: str
    description: str
    enabled: bool
    addresses: list[str]      # CIDR, as the firewall reports them (without CARP addresses: those are the virtual IPs below)


class DhcpCacheVip(BaseModel):
    """No CARP password: the network read never carries it into `NetVip`."""
    uuid: str
    interface: str
    mode: str
    address: str
    vhid: str | None = None
    description: str = ""


class DhcpCacheHost(BaseModel):     # dnsmasq `hosts.host`
    uuid: str
    host: str
    domain: str
    ip: str
    hwaddr: str
    description: str


class DhcpCacheRange(BaseModel):    # dnsmasq `dhcp_ranges.range`
    uuid: str
    interface: str
    start_addr: str
    end_addr: str
    subnet_mask: str
    nosync: bool
    description: str


class DhcpCacheKeaSubnet(BaseModel):
    uuid: str
    subnet: str
    pools: str
    description: str


class DhcpCacheKeaReservation(BaseModel):
    uuid: str
    subnet: str
    ip_address: str
    hw_address: str
    hostname: str
    description: str


class DhcpCacheIscInterface(BaseModel):
    if_: str                  # key in config.xml (lan, opt1, ...)
    enabled: bool
    range_from: str
    range_to: str
    staticmaps: list[IscStaticMap]


class HostDhcpData(BaseModel):
    services: DhcpServices | None = None            # None = the detection could not be read
    kea_ha: bool | None = None                      # Kea `ha.enabled`; None = not read / no Kea (UNCHECKED live, shape from fixture kea_dhcpv4_get_ha)
    interfaces: list[DhcpCacheInterface] = []
    vips: list[DhcpCacheVip] = []
    dnsmasq_hosts: list[DhcpCacheHost] = []
    dnsmasq_ranges: list[DhcpCacheRange] = []
    kea_subnets: list[DhcpCacheKeaSubnet] = []
    kea_reservations: list[DhcpCacheKeaReservation] = []
    isc: list[DhcpCacheIscInterface] = []
    # Where the ISC part came from: "ok" (newest local backup, `isc_backup_at`), "none" (ISC not installed / not known), "no_backup", "too_old"
    # (older than 7 days), "unreadable". The firewall is never asked for it (isc_source.from_backup).
    isc_state: Literal["ok", "none", "no_backup", "too_old", "unreadable"] = "none"
    isc_backup_at: datetime | None = None
    # Sections of the firewall that could not be read (HostNetwork.unavailable, narrowed to the DHCP ones) and sections cut at the row limit.
    unavailable: list[str] = []
    truncated: list[str] = []


class HostDhcpCopy(BaseModel):
    """One firewall with its cached DHCP data; `fetched_at` None = never read."""
    host_id: str
    host_name: str
    cluster_name: str | None = None
    fetched_at: datetime | None = None
    error: str | None = None
    data: HostDhcpData = HostDhcpData()
