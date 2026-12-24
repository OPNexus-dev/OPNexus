from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, StringConstraints

from app.schemas.dns import DnsLiveCheck


class NetAddress(BaseModel):
    address: str  # CIDR, e.g. 192.168.1.2/24
    # Set for CARP addresses only
    vhid: str | None = None
    carp_status: str | None = None


class NetInterface(BaseModel):
    device: str
    identifier: str | None  # OPNsense's own name (wan, lan, opt3) — None when unassigned
    description: str
    status: str
    enabled: bool
    is_physical: bool
    mtu: str | None
    mac: str | None
    media: str | None
    vlan_tag: str | None
    vlan_parent: str | None
    ipv4_type: str | None  # "Static IPv4" / "DHCP" ... (assigned interfaces only)
    ipv6_type: str | None
    addresses: list[NetAddress]
    pending_action: str | None = None
    # Listed in the firewall's interface assignment (wan, lan, optN) — only those can be edited or removed.
    assigned: bool = False
    # This is the interface the firewall answers OPNexus on. Changing it can cut the connection.
    is_management: bool = False


class NetVlan(BaseModel):
    uuid: str
    parent: str
    tag: str
    pcp: str | None
    description: str
    device: str | None


class NetVip(BaseModel):
    """No CARP password here, by design: OPNsense returns it in plain text."""
    uuid: str
    interface: str
    interface_label: str
    mode: str
    address: str
    vhid: str | None
    advbase: str | None
    advskew: str | None
    description: str


class NetGateway(BaseModel):
    uuid: str
    name: str
    description: str
    interface: str
    interface_label: str
    ip_protocol: str
    address: str
    is_default: bool
    disabled: bool
    priority: str | None
    status: str


class NetRoute(BaseModel):
    uuid: str
    network: str
    gateway: str
    description: str
    disabled: bool


class NetDnsHost(BaseModel):
    uuid: str
    hostname: str
    domain: str
    record_type: str
    server: str
    enabled: bool
    description: str


class NetDhcpHost(BaseModel):
    uuid: str
    host: str
    domain: str
    ip: str
    hwaddr: str
    lease_time: str
    description: str


class NetKeaSubnet(BaseModel):
    uuid: str
    subnet: str
    pools: str
    routers: str
    dns_servers: str
    description: str
    # "Collect options automatically" (WP-16, DHCP check `kea_autocollect`). None = the row did not carry the field (UNCHECKED: no Kea in
    # the lab, the key `option_data_autocollect` is the one the change path already uses), so nothing is claimed either way.
    option_data_autocollect: bool | None = None
    # The interface a subnet is bound to, when the row names one ("" = by address only). Only for the protection of the Kea settings (P2-15), not part of any answer.
    interface: str = Field(default="", exclude=True)


class NetKeaReservation(BaseModel):
    uuid: str
    subnet: str
    ip_address: str
    hw_address: str
    hostname: str
    description: str


class NetDhcpRange(BaseModel):
    uuid: str
    interface: str
    start_addr: str
    end_addr: str
    subnet_mask: str
    lease_time: str
    domain: str
    # dnsmasq: an entry marked "nosync" is meant to differ between the HA nodes; the HA sync leaves it alone.
    nosync: bool
    description: str
    # 1.46 V4: the interface a constructor range (an IPv6 range given as a partial address) takes its prefix from, and its router advertisement modes (comma separated)
    constructor: str = ""
    ra_mode: str = ""


class NetDnsForward(BaseModel):
    """An Unbound forward (`kind` "forward") or DNS over TLS upstream (`kind` "dot"). Fields from the live rows of
    unbound/settings/search_forward and search_dot (fixtures unbound_search_forward / unbound_search_dot)."""
    uuid: str
    kind: Literal["forward", "dot"]
    enabled: bool
    domain: str
    server: str
    port: str
    verify: str
    description: str


class HostNetwork(BaseModel):
    host_id: str
    host_name: str
    interfaces: list[NetInterface]
    vlans: list[NetVlan]
    vips: list[NetVip]
    gateways: list[NetGateway]
    routes: list[NetRoute]
    dns_hosts: list[NetDnsHost] = []
    dhcp_hosts: list[NetDhcpHost] = []
    kea_subnets: list[NetKeaSubnet] = []
    kea_reservations: list[NetKeaReservation] = []
    dhcp_ranges: list[NetDhcpRange] = []
    dns_forwards: list[NetDnsForward] = []
    management_device: str | None
    # The firewall's own API can set interface IPs/types (OPNsense >= ~26.7.6). Older 26.7.x
    # only lists assignments. Detected from the data, not from a version number.
    can_configure_interfaces: bool
    # Sections the firewall could not deliver (e.g. older OPNsense without that API) — never silently empty.
    unavailable: list[str]


class NetworkChangeRequest(BaseModel):
    kind: Literal["vlan", "vip", "gateway", "route", "interface", "dns_host", "dhcp_host", "kea_subnet", "kea_reservation",
                  "tunable", "cron_job", "syslog_destination", "gateway_group", "lagg", "bridge", "loopback", "gre", "gif", "vxlan", "dns_forward", "dns_dot", "dhcp_range",
                  "kea_settings", "kea_ctrl_agent", "unbound_settings", "dnsmasq_settings",
                  "dns_host_alias", "dns_acl", "dnsmasq_domain", "kea_option", "dnsmasq_option", "dnsmasq_boot", "dnsmasq_tag", "dns_dnsbl", "kea_peer",
                  "dhcrelay_relay", "dhcrelay_dest", "kea_ddns", "kea_subnet_ddns"]
    action: Literal["add", "set", "del"]
    # Goes into a URL path, so only plain identifiers.
    uuid: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.:-]{1,64}$")
    fields: dict[str, Any] = Field(default_factory=dict)


class NetworkExistsRequest(BaseModel):
    """RV29: does the object the fields describe exist on this firewall already? (reads only)"""
    kind: str = Field(max_length=40)
    fields: dict[str, Any] = Field(default_factory=dict)


class NetworkExists(BaseModel):
    # same: same key and same values; different: same key, `differs` names the fields; absent; unknown: no natural key for the kind, or the firewall cannot be read
    state: Literal["same", "different", "absent", "unknown"]
    uuid: str | None = None
    differs: list[str] = Field(default_factory=list)


class NetworkChangeExecute(NetworkChangeRequest):
    preview_token: str = Field(min_length=64, max_length=64)
    acknowledge: bool = False
    # Q7-03 (1.44 Phase 2, P2-03): the codes of the risks the person has seen. Set -> it must equal the risks the firewall's state shows at execute
    # (else 409 NETWORK_ACK_STALE); absent -> the plain `acknowledge` above, as before (API compatibility). The preview token does not cover it.
    acknowledged_risks: list[Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{1,64}$")]] | None = Field(default=None, max_length=32)
    # P2-21: the history entry this change takes back. Checked at execute (a finished entry of this firewall, not taken back yet) and written to the audit row.
    undo_of: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class NetworkChangeRisk(BaseModel):
    code: str
    params: dict[str, Any] = Field(default_factory=dict)


class NetworkFieldChange(BaseModel):
    field: str
    before: str | None
    after: str | None


class NetworkChangeSyncRole(BaseModel):
    """The firewall's role in OPNsense's HA config sync for the section the change belongs to (DNS kinds only)."""
    role: Literal["source", "receiver", "none", "unknown"]
    source_host: str | None = None


class NetworkChangePreview(BaseModel):
    token: str
    kind: str
    action: str
    uuid: str | None
    host_id: str
    host_name: str
    changes: list[NetworkFieldChange]
    # H-3: a readable name for a value of `changes` that is an id on the firewall (field -> value -> name; Kea reservation `subnet`: uuid -> network).
    labels: dict[str, dict[str, str]] = Field(default_factory=dict)
    risks: list[NetworkChangeRisk]
    warnings: list[NetworkChangeRisk]
    blocks: list[NetworkChangeRisk]
    requires_acknowledgement: bool
    management_device: str | None
    can_execute: bool
    ha_sync: NetworkChangeSyncRole | None = None
    reboot_needed: bool = False                 # 1.47 B-5: a tunable of type "t" (boot) acts only after a reboot; OPNexus never reboots


class NetworkChangeResult(BaseModel):
    status: str
    uuid: str | None
    verified: bool
    mismatches: list[str]
    backup_id: str
    event_id: str | None = None                 # RV30: the history entry of this change: the result dialog passes it as `undo_of` when the person takes the change back
    live_check: DnsLiveCheck | None = None      # P2-12: only for a host override (A/AAAA); extra information, never part of `verified`
    health: str | None = None                   # 1.47 B-5: "ok" after a runtime tunable (the API answered the small and the large read afterwards)
    reboot_needed: bool = False                 # 1.47 B-5: a boot tunable acts only after a reboot
    ha_sync: list[dict] | None = None           # 1.46: the sync items whose partner does not have this change yet ([{item, receivers}]); None: nothing to say
