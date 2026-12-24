"""Move from ISC dhcpd to Kea or dnsmasq, stage 1: the report (1.44 Phase 2, P2-13). Pure: a parsed ISC configuration and what the firewall already holds
go in, a report comes out. No I/O, nothing written, no secret (the parser never reads one).

`plan(isc, target, existing)` walks every element of the ISC configuration and says what becomes of it (verdict, reason code, proposed target objects).
The mapping table (plan 1.44 phase 2, section P2-13) is the rule book; each rule sits in one place below and has a test case:

  Kea     interface network -> subnet4.subnet; range/pool -> pools; defaultleasetime -> valid_lifetime; gateway/dnsserver/ntpserver/domain/domainsearchlist/
          tftp/bootfilename/filename/nextserver -> option_data.* / next_server of the subnet; wins/rootpath/ldap/mtu/number options -> own options
          (`kea_option`); ignoreuids -> match-client-id 0 (inverted); static assignments -> reservations. Not mappable: maxleasetime, the per-architecture boot
          files, signed 8/16 bit options, wpad, denyunknown, MAC allow/deny, static ARP, minsecs, netmask, failover, DDNS (the key must be typed again).
  dnsmasq range -> dhcp_range; assignments -> dhcp_host; options -> dhcp_option; netboot -> dhcp_boot.
  Both: access control (denyunknown, MAC allow/deny on the interface or a pool) makes the range/pool manual (`access_control_lost`); next-server, filename*
  and rootpath only count with `netboot` on (else `not_needed`/`netboot_off`); a Kea subnet whose ranges cannot move is manual (`subnet_without_pool`).
  `targets` carry option VALUES: the route strips them for a caller without `hosts.prepare` (`strip_values`).

Facts the rules rely on (OPNsense 26.7.10 source, plan section 2.1): with `option_data_autocollect = 1` saving the Kea settings overwrites routers, DNS and NTP
servers of the subnet with the interface address (F-5). In ISC an EMPTY gateway means "the interface address" (and an empty DNS list "the interface address or the
system DNS", UNCHECKED): an empty value counts as the interface address, so the subnet gets `option_data_autocollect = 1` when every one of the three is empty or
exactly the interface address (Kea then also sends the interface address as NTP server: hint), and `0` otherwise, with an empty router or DNS filled with the
interface address explicitly (an item of its own, UNCHECKED). Live run K3: the reset does not need an `interface` on the subnet (it is decided by "the interface address
lies inside the subnet CIDR"), but the values of an autocollect subnet stay EMPTY until the next `kea/dhcpv4/set` fills them: the apply step that saves the Kea
settings (P2-15) must come before the service is switched on, and P2-20 must keep that order (hint `autocollect_filled_on_save`). Kea refuses a pool outside its subnet, a reservation outside it and a second reservation with the same address; a Kea subnet that
overlaps one of ours is a conflict, not only an equal one.
Live L-A0/L-A3 (test-fw-3, os-isc-dhcp 1.0_7): every field name of the parser is the one the plugin writes; a mapping without an address has no `<ipaddr>`, one with a client
identifier only has no `<mac>`; the plugin writes the client identifier as QUOTED TEXT into dhcpd.conf (ISC compares ASCII text, Kea `client-id` wants hex bytes: stays manual,
`client_id_unverified`); the form sends `bootfilename` AND (with network booting) `filename`: two different values are manual (`boot_file_two_values`, also the reason of the
server/next-server items that wait for the choice); a false checkbox writes no element at all.
H5 (1.45): an interface that has ISC data but will have no DHCP after the move is named, not hidden: the ISC checkbox off (`interface_disabled`), the interface itself
switched off (`interface_off`) or without link (`interface_down`) is `manual` with `MigrationInterface.no_dhcp` set and the note `no_dhcp_after`; nothing of it is planned.
The link state is read from the firewall's interface list (`NetInterface.status`, `.enabled`), UNCHECKED live: the status text of an interface without link ("no carrier").
The special cases that need a person (an assignment without address, a number option without a usable code) are also listed in `MigrationReport.todo` with the host name
from the configuration (never a MAC address). A virtual IP of a network can be chosen as DNS server and router of the subnet (`to_batch`, `dns_override`/`gateway_override`).
UNCHECKED against a live Kea (live step L-D2 pending): the field name `match-client-id`, a reservation without an address, the `hex`
encoding with colons, a subnet without pools, what ISC sends for `wpad`, whether `<denyunknown/>` empty means true.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field

from app.schemas.dhcp import IscConfig, IscInterface, IscOptions, IscPool, IscStaticMap
from app.schemas.dhcp_migration import (PERSONAL_CATEGORIES, VERDICTS, MigrationBatchPlan, MigrationBatchRow, MigrationInterface, MigrationItem, MigrationReport,
                                        MigrationSkipped, MigrationStaticStats, MigrationStats, MigrationSubject, MigrationTarget, MigrationTodo, MigrationVip)
from app.schemas.network import HostNetwork

# The report looks at this many static assignments at most (all interfaces together); the rest is counted, not looked at.
MAX_PLAN_STATICMAPS = 2000
MAX_TODO = 500                  # the most entries of the "to do by hand" list; `todo_total` counts all
RANK = {"not_needed": 0, "direct": 1, "adapted": 2, "manual": 3, "conflict": 4}

_MAC = re.compile(r"^[0-9a-f]{2}([:-][0-9a-f]{2}){5}\Z")
_HEX_COLON = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2})*\Z")
_DOMAIN = re.compile(r"^[A-Za-z0-9_]([A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?\.?\Z")
_BOOL_ON, _BOOL_OFF = ("true", "on", "yes", "1"), ("false", "off", "no", "0")

# What the Kea option_data fields of a subnet and a reservation are called (the names of the network change flow).
KEA_AUTOCOLLECT_FIELDS = ("option_data.routers", "option_data.domain_name_servers", "option_data.ntp_servers")      # = network_kinds_dhcp.KEA_AUTOCOLLECT_FIELDS (a test holds them together)
KEA_FIELD = {"gateway": "option_data.routers", "dnsserver": "option_data.domain_name_servers", "ntpserver": "option_data.ntp_servers",
             "domain": "option_data.domain_name", "domainsearchlist": "option_data.domain_search", "tftp": "option_data.tftp_server_name"}
# The option keys of an assignment Kea can carry as option_data of a reservation; every other key of an assignment is "manual".
_ARCH_FILES = ("filename32", "filename64", "filename32arm", "filename64arm", "filenameipxe")
# What the plugin sends only while "enable network booting" is on (UNCHECKED against a live ISC): next-server, the boot file names of the form and the root path.
_NETBOOT_KEYS = ("filename", "nextserver", "rootpath", *_ARCH_FILES)
_STATICMAP_UNMAPPED = ("winsserver", "rootpath", "ldap", "wpad", "interface_mtu", "defaultleasetime", "maxleasetime", "ddnsdomain")
# DHCP option codes this report writes itself on one interface: a number option with the same code is a duplicate.
_OWN_CODES = {"winsserver": 44, "rootpath": 17, "ldap": 95, "interface_mtu": 26}
_RESERVED_CODES = {3, 6, 15, 42, 44, 17, 26, 66, 67, 95, 119, 121, 252}


# ── small validators ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _ip4(text: str):
    try:
        return ipaddress.IPv4Address(text.strip())
    except ValueError:
        return None


def _net4(text: str):
    try:
        return ipaddress.IPv4Network(text.strip(), strict=False)
    except ValueError:
        return None


def _uint(text: str, low: int = 0, high: int = 2**32 - 1) -> int | None:
    text = text.strip()
    return int(text) if text.isascii() and text.isdecimal() and low <= int(text) <= high else None


def _safe(text: str) -> bool:
    """Kea refuses a double quote and a line break in the text fields of option_data (plan 2.1); a control character never gets here (the parser cleaned it)."""
    return '"' not in text and "\n" not in text and "\r" not in text


def _mac(text: str) -> str:
    text = text.strip().lower()
    return text.replace("-", ":") if _MAC.match(text) else ""


def _domains_ok(text: str) -> list[str] | None:
    parts = [p for p in re.split(r"[ ;,]+", text.strip()) if p]
    return parts if parts and all(_DOMAIN.match(p) for p in parts) else None


def _desc(*parts: str) -> str:
    return " ".join(p for p in parts if p)[:200]


_MAC_ANYWHERE = re.compile(r"(?i)[0-9a-f]{2}([:-][0-9a-f]{2}){5}|\b[0-9a-f]{12}\b")


def _add_todo(run: "_Run", interface: str, category: str, reason: str, item_id: str, source: str, n: int, hostname: str = "") -> None:
    """One entry of the "to do by hand" list (H5 d). The name is the host name of the configuration; a name that is or contains a MAC address (some people name
    a host after its MAC) is as good as none: source and number instead. Never the MAC address of the assignment."""
    name = hostname.strip()
    named = bool(name) and _MAC_ANYWHERE.search(name) is None
    run.todo_total += 1
    if len(run.todo) < MAX_TODO:
        run.todo.append(MigrationTodo(interface=interface, category=category, reason=reason, name=name if named else f"{source} #{n}", named=named, item_id=item_id))


# ── what the firewall already holds (conflicts) ───────────────────────────────────────────────────────────────────────────────────
@dataclass
class _Existing:
    checked: bool = False
    kea_subnets: dict[str, str] = field(default_factory=dict)             # network CIDR -> uuid
    kea_nets: list[tuple[ipaddress.IPv4Network, str]] = field(default_factory=list)   # the same, for "overlaps"
    kea_res_ip: dict[str, str] = field(default_factory=dict)              # address -> uuid
    kea_res_info: dict[str, tuple[str, str]] = field(default_factory=dict)   # address -> (network CIDR, mac): "the same reservation is already there" (P2-20)
    kea_res_mac: set[tuple[str, str]] = field(default_factory=set)        # (network CIDR, mac)
    dns_ranges: list[tuple[str, int, int, str]] = field(default_factory=list)   # (interface, first, last, uuid)
    dns_ip: dict[str, str] = field(default_factory=dict)
    dns_mac: dict[str, str] = field(default_factory=dict)
    links: dict[str, tuple[bool, str]] = field(default_factory=dict)      # interface identifier -> (switched on, status text such as "up" or "no carrier"); H5 b
    vips: dict[str, list[MigrationVip]] = field(default_factory=dict)     # interface identifier -> its IPv4 virtual IPs (carp, ipalias); H5 a


# What the status of an interface says when it has no link (UNCHECKED live: the exact texts of 26.7.10; FreeBSD ifconfig says "no carrier").
_NO_LINK = ("no carrier", "down")


def _existing(net: HostNetwork | None, target: str) -> _Existing:
    ex = _Existing()
    if net is None:
        return ex
    for i in net.interfaces:
        if i.identifier:
            ex.links[i.identifier] = (bool(i.enabled), (i.status or "").strip().lower())
    for v in net.vips:
        addr = _ip4(v.address.split("/")[0]) if v.address else None
        if addr is not None and v.mode.lower() in ("carp", "ipalias") and v.interface:
            ex.vips.setdefault(v.interface, []).append(MigrationVip(address=str(addr), mode=v.mode.lower(), vhid=v.vhid or ""))
    missing = set(net.unavailable)
    if target == "kea":
        ex.checked = not missing & {"kea_subnets", "kea_reservations"}
        by_uuid = {}
        for s in net.kea_subnets:
            n = _net4(s.subnet)
            if n is not None:
                ex.kea_subnets[str(n)] = s.uuid
                ex.kea_nets.append((n, s.uuid))
                by_uuid[s.uuid] = str(n)
        for r in net.kea_reservations:
            ip = _ip4(r.ip_address or "")
            # The inventory names the subnet of a reservation by the firewall's display text (its network), the raw uuid only when the row has no such text.
            cidr = by_uuid.get(r.subnet) or (str(n) if (n := _net4(r.subnet or "")) is not None else "")
            if ip is not None:
                ex.kea_res_ip[str(ip)] = r.uuid
                ex.kea_res_info[str(ip)] = (cidr, _mac(r.hw_address or ""))
            if cidr and _mac(r.hw_address or ""):
                ex.kea_res_mac.add((cidr, _mac(r.hw_address)))
    else:
        ex.checked = not missing & {"dhcp_ranges", "dhcp_hosts"}
        for rg in net.dhcp_ranges:
            a, b = _ip4(rg.start_addr or ""), _ip4(rg.end_addr or "") or _ip4(rg.start_addr or "")
            if a is not None and b is not None:
                ex.dns_ranges.append((rg.interface, int(a), int(b), rg.uuid))
        for h in net.dhcp_hosts:
            ip = _ip4(h.ip or "")
            if ip is not None:
                ex.dns_ip[str(ip)] = h.uuid
            for m in re.split(r"[,\s]+", h.hwaddr or ""):
                if _mac(m):
                    ex.dns_mac[_mac(m)] = h.uuid
    return ex


# ── building one interface ────────────────────────────────────────────────────────────────────────────────────────────────────────
class _Verdict:
    """The worst verdict of several rules: an item is as bad as its worst rule. `reason` is the worst rule's, every other reason that was noted is a hint."""
    def __init__(self) -> None:
        self.verdict, self.reason, self.hints = "direct", "", []

    def note(self, verdict: str, reason: str = "") -> None:
        if RANK[verdict] > RANK[self.verdict] or (verdict == self.verdict and not self.reason):
            if self.reason and self.reason != reason:
                self.hints.append(self.reason)
            self.verdict, self.reason = verdict, reason
        elif reason and reason != self.reason:
            self.hints.append(reason)


@dataclass
class _Run:
    """State over the whole configuration."""
    target: str
    ex: _Existing
    budget: int
    used_ips: set[str] = field(default_factory=set)
    mac_interfaces: dict[str, set[str]] = field(default_factory=dict)
    skipped: int = 0
    todo: list[MigrationTodo] = field(default_factory=list)
    todo_total: int = 0


class _Iface:
    def __init__(self, run: _Run, f: IscInterface) -> None:
        self.run, self.f, self.key = run, f, f.if_
        self.items: list[MigrationItem] = []
        net = _net4(f"{f.net_ip}/{f.net_prefix}") if f.net_ip and f.net_prefix is not None else None
        self.net = net
        self.sref = f"kea_subnet:{self.key}"
        self.subnet_id = f"{self.key}/network/subnet"
        self.sub_conflict = ""                       # uuid of an existing Kea subnet with the same network, or one that overlaps it (`sub_exact` False)
        self.sub_exact = True
        self.spans: list[tuple[int, int]] = []       # the dynamic ranges (main + pools), for "an assignment lies in the pool"
        self.range_refs: list[str] = []              # dnsmasq: refs of the ranges of this interface
        self.stats = MigrationStaticStats()
        self.macs_seen: set[str] = set()

    def add(self, category: str, source: str, verdict: str, reason: str = "", *, hints=(), params=None, targets=(), subject=None, ident: str = "") -> MigrationItem:
        item = MigrationItem(id=f"{self.key}/{category}/{source}" + (f"/{ident}" if ident else ""), interface=self.key, category=category, source=source,
                             verdict=verdict, reason=reason, hints=[h for h in dict.fromkeys(hints) if h != reason], params=params or {}, targets=list(targets), subject=subject)
        self.items.append(item)
        return item

    def sub(self, **fields: str) -> MigrationTarget:
        return MigrationTarget(ref=self.sref, kind="kea_subnet", fields=dict(fields))


def _span_of(first: str, last: str) -> tuple[int, int] | None:
    a, b = _ip4(first), _ip4(last)
    return (int(a), int(b)) if a is not None and b is not None and int(a) <= int(b) else None


def _range_check(c: _Iface, first: str, last: str) -> tuple[str, str]:
    """(verdict, reason) of one range or pool: ok / incomplete / invalid / outside the interface network."""
    if not first or not last:
        return "manual", "range_incomplete"
    span = _span_of(first, last)
    if span is None:
        return "manual", "range_invalid"
    if c.net is not None and not (int(c.net.network_address) <= span[0] and span[1] <= int(c.net.broadcast_address)):
        return "manual", "range_outside_interface_net"
    return "direct", ""


def _pool_differs(pool: IscPool, f: IscInterface) -> bool:
    if pool.other_settings:
        return True
    for name in IscOptions.model_fields:
        mine, base = getattr(pool.opts, name), getattr(f.opts, name)
        if mine and mine != base:
            return True
    return False


# ── Kea ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _kea_rows(o: IscOptions, category_option: str, category_boot: str, netboot: bool = True) -> list[dict]:
    """The option rows of one interface or assignment that become fields of a Kea subnet or reservation (or are not mappable). Each row: category,
    source, verdict, reason, fields, hints. `netboot` False (the interface has network booting off): what the plugin does not send is not mapped."""
    rows: list[dict] = []

    def row(category, source, verdict, reason="", fields=None, hints=()):
        rows.append(dict(category=category, source=source, verdict=verdict, reason=reason, fields=fields or {}, hints=list(hints)))

    if o.gateway:
        if o.gateway.lower() == "none":
            row(category_option, "gateway", "direct", "gateway_none", {KEA_FIELD["gateway"]: ""})
        elif _ip4(o.gateway) is None:
            row(category_option, "gateway", "manual", "invalid_address")
        else:
            row(category_option, "gateway", "direct", "", {KEA_FIELD["gateway"]: o.gateway.strip()})
    for key in ("dnsserver", "ntpserver"):
        values = getattr(o, key)
        if values:
            if all(_ip4(v) is not None for v in values):
                row(category_option, key, "direct", "", {KEA_FIELD[key]: ",".join(v.strip() for v in values)})
            else:
                row(category_option, key, "manual", "invalid_address")
    if o.domain:
        row(category_option, "domain", *(("direct", "") if _DOMAIN.match(o.domain) and _safe(o.domain) else ("manual", "invalid_value")),
            {KEA_FIELD["domain"]: o.domain} if _DOMAIN.match(o.domain) and _safe(o.domain) else {})
    if o.domainsearchlist:
        parts = _domains_ok(o.domainsearchlist)
        row(category_option, "domainsearchlist", *(("direct", "") if parts else ("manual", "invalid_value")),
            {KEA_FIELD["domainsearchlist"]: ",".join(parts)} if parts else {})
    if o.tftp:
        row(category_boot, "tftp", *(("direct", "") if _safe(o.tftp) else ("manual", "unsafe_characters")), {KEA_FIELD["tftp"]: o.tftp} if _safe(o.tftp) else {})
    if not netboot:
        for name in ("filename", "nextserver", *_ARCH_FILES):
            if getattr(o, name):
                row(category_boot, name, "not_needed", "netboot_off")
    boot_values = {v for v in (o.bootfilename, o.filename if netboot else "") if v}
    if boot_values:
        source = "bootfilename" if o.bootfilename else "filename"
        if len(boot_values) > 1:
            row(category_boot, source, "manual", "boot_file_two_values")
        elif not _safe(next(iter(boot_values))):
            row(category_boot, source, "manual", "unsafe_characters")
        else:
            row(category_boot, source, "direct", "", {"option_data.boot_file_name": next(iter(boot_values))}, hints=["filename_also_set"] if len(
                [v for v in (o.bootfilename, o.filename if netboot else "") if v]) > 1 else [])
    if o.nextserver and netboot:
        row(category_boot, "nextserver", *(("direct", "") if _ip4(o.nextserver) is not None else ("manual", "invalid_address")),
            {"next_server": o.nextserver.strip()} if _ip4(o.nextserver) is not None else {})
    for name in _ARCH_FILES:
        if getattr(o, name) and netboot:
            row(category_boot, name, "manual", "arch_specific_boot")
    return rows


# Live 1.44 (LBC-2): OPNsense 26.7.10 takes only `hex` for the private option codes (Kea defines nothing for them), and hex = byte pairs without `:` or `0x`.
_PRIVATE_CODES = range(224, 255)


def _hex_of(encoding: str, data: str) -> str | None:
    """The bytes a typed option value stands for on the wire (network byte order), as hex; None for an encoding that is not converted."""
    try:
        if encoding == "string":
            return data.encode("utf-8").hex()
        if encoding == "boolean":
            return "01" if data == "true" else "00"
        if encoding in ("uint8", "uint16", "uint32"):
            return int(data).to_bytes(int(encoding[4:]) // 8, "big").hex()
        if encoding == "int32":
            return int(data).to_bytes(4, "big", signed=True).hex()
        if encoding == "ipv4-address":
            return ipaddress.IPv4Address(data).packed.hex()
    except (ValueError, OverflowError):
        return None
    return None


def _number_option_kea(item) -> tuple[str, str, dict[str, str]]:
    """(verdict, reason, fields of a kea_option) of one ISC number option. A private code (224-254) is sent as hex whatever its ISC type is (`hex_encoding`)."""
    verdict, reason, fields = _typed_number_option(item)
    if fields and fields["encoding"] != "hex" and int(fields["code"]) in _PRIVATE_CODES:
        data = _hex_of(fields["encoding"], fields["data"])
        if data is None:
            return "manual", "unknown_option_type", {}
        return "adapted", "hex_encoding", {**fields, "encoding": "hex", "data": data}
    return verdict, reason, fields


def _typed_number_option(item) -> tuple[str, str, dict[str, str]]:
    code = _uint(item.number, 1, 254)
    if code is None:
        return "manual", "invalid_option_code", {}
    kind, value = item.type, item.value
    fields = {"code": str(code)}
    if kind in ("text", "string"):
        if kind == "string" and len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        elif kind == "string" and _HEX_COLON.match(value):
            return "adapted", "hex_encoding", {**fields, "encoding": "hex", "data": value.replace(":", "").lower()}      # OPNsense: byte pairs, no colons
        if not _safe(value):
            return "manual", "unsafe_characters", {}
        return "direct", "", {**fields, "encoding": "string", "data": value}
    if kind == "boolean":
        low = value.strip().lower()
        if low not in _BOOL_ON + _BOOL_OFF:
            return "manual", "invalid_value", {}
        return ("direct" if low in ("true", "false") else "adapted"), ("" if low in ("true", "false") else "boolean_normalised"), {
            **fields, "encoding": "boolean", "data": "true" if low in _BOOL_ON else "false"}
    unsigned = re.fullmatch(r"unsigned integer (8|16|32)", kind)      # the type text comes from the file: only these three, no arithmetic on anything else
    if unsigned:
        bits = int(unsigned.group(1))
        number = _uint(value, 0, 2**bits - 1)
        return ("direct", "", {**fields, "encoding": f"uint{bits}", "data": str(number)}) if number is not None else ("manual", "value_out_of_range", {})
    if kind == "signed integer 32":
        text = value.strip()
        ok = re.fullmatch(r"-?[0-9]{1,10}", text) is not None and -(2**31) <= int(text) <= 2**31 - 1
        return ("direct", "", {**fields, "encoding": "int32", "data": str(int(text))}) if ok else ("manual", "value_out_of_range", {})
    if kind in ("signed integer 8", "signed integer 16"):
        return "manual", "kea_no_int8_int16", {}
    if kind == "ip-address":
        return ("direct", "", {**fields, "encoding": "ipv4-address", "data": value.strip()}) if _ip4(value) is not None else ("manual", "option_value_hostname", {})
    return "manual", "unknown_option_type", {}


def _own_option(c: _Iface, source: str, code: int, encoding: str, data: str, verdict: str = "adapted", reason: str = "kea_option", ident: str = "") -> MigrationItem:
    ref = f"kea_option:{c.key}:{code}"
    return c.add("option", source, verdict, reason, ident=ident, targets=[
        MigrationTarget(ref=ref, kind="kea_option", fields={"code": str(code), "encoding": encoding, "data": data, "description": f"ISC {c.key} option {code}"}),
        MigrationTarget(ref=c.sref, kind="kea_subnet", refs={"option": [ref]})])


def _autocollect(f: IscInterface) -> str:
    """`option_data_autocollect` of the subnet: "1" when routers, DNS and NTP servers would all be the interface address anyway (an EMPTY value is the
    interface address in ISC: B1); with anything else the firewall's own collection would overwrite it when the Kea settings are saved (F-5)."""
    ip, o = f.net_ip, f.opts

    def own(values: list[str]) -> bool:
        return not values or (len(values) == 1 and values[0].strip() == ip)

    return "1" if ip and o.gateway.strip() in ("", ip) and own(o.dnsserver) and own(o.ntpserver) else "0"


def _collect_off(c: _Iface) -> bool:
    """The subnet of this interface is created with `option_data_autocollect = 0` (and there is a subnet to write the values to)."""
    return c.net is not None and bool(c.f.net_ip) and not c.sub_conflict and _autocollect(c.f) == "0"


def _kea_interface(c: _Iface) -> None:
    f, o, ex = c.f, c.f.opts, c.run.ex
    # subnet
    if c.net is None:
        c.add("network", "interface_network", "manual", "interface_without_ipv4", params={"address_type": "none"})
    else:
        existing = ex.kea_subnets.get(str(c.net))
        fields = {"subnet": str(c.net), "description": _desc("ISC", c.key), "option_data_autocollect": _autocollect(f)}
        if existing:
            c.sub_conflict = existing
            c.add("network", "subnet", "conflict", "kea_subnet_exists", params={"existing": existing})
        elif (overlap := next((u for n, u in ex.kea_nets if n.overlaps(c.net)), "")):
            c.sub_conflict, c.sub_exact = overlap, False
            c.add("network", "subnet", "conflict", "kea_subnet_overlaps", params={"existing": overlap})
        else:
            on = fields["option_data_autocollect"] == "1"
            hints = ["autocollect_filled_on_save"] if on else ["autocollect_off"]
            if on and not o.ntpserver:
                hints.append("autocollect_adds_ntp")
            if on and not o.dnsserver:
                hints.append("isc_default_unchecked")          # what ISC sends for an empty DNS list (interface address or system DNS) is not checked live
            if not o.defaultleasetime:
                hints.append("lease_default_differs")
            c.add("network", "subnet", "direct", "", hints=hints, targets=[c.sub(**fields)])
    # range and pools
    if f.range_from or f.range_to:
        verdict, reason = _range_check(c, f.range_from, f.range_to)
        span = _span_of(f.range_from, f.range_to)
        if span:
            c.spans.append(span)
        if verdict == "direct" and (f.denyunknown or f.mac_filter):
            verdict, reason = "manual", "access_control_lost"
        c.add("range", "range", verdict, reason, targets=[c.sub(pools=f"{f.range_from.strip()}-{f.range_to.strip()}")] if verdict == "direct" else [])
    for n, pool in enumerate(f.pools, 1):
        verdict, reason = _range_check(c, pool.range_from, pool.range_to)
        span = _span_of(pool.range_from, pool.range_to)
        if span:
            c.spans.append(span)
        if verdict == "direct":
            verdict, reason = "adapted", "pool_options_lost" if _pool_differs(pool, f) else "pool_merged"
            if pool.access_control or f.denyunknown or f.mac_filter:
                verdict, reason = "manual", "access_control_lost"
        c.add("pool", "pool", verdict, reason, ident=str(n), params={"n": n},
              targets=[c.sub(pools=f"{pool.range_from.strip()}-{pool.range_to.strip()}")] if verdict == "adapted" else [])
    # an empty router or DNS list is the interface address in ISC: with autocollect off it has to be written (B1)
    if _collect_off(c):
        if not o.gateway:
            c.add("option", "gateway", "adapted", "gateway_default_interface", hints=["isc_default_unchecked"], targets=[c.sub(**{KEA_FIELD["gateway"]: f.net_ip})])
        if not o.dnsserver:
            c.add("option", "dnsserver", "adapted", "dns_default_interface", hints=["isc_default_unchecked"],
                  targets=[c.sub(**{KEA_FIELD["dnsserver"]: f.net_ip})])
    # lease times
    if o.defaultleasetime:
        seconds = _uint(o.defaultleasetime, 1, 2**31 - 1)
        c.add("lease_time", "defaultleasetime", *(("direct", "") if seconds is not None else ("manual", "invalid_value")),
              targets=[c.sub(valid_lifetime=str(seconds))] if seconds is not None else [])
    if o.maxleasetime:
        c.add("lease_time", "maxleasetime", "manual", "kea_no_max_lifetime")
    # option_data of the subnet, boot
    collected = c.net is not None and bool(f.net_ip) and _autocollect(f) == "1"
    for r in _kea_rows(o, "option", "boot", f.netboot):
        if collected and r["verdict"] == "direct" and any(name in KEA_AUTOCOLLECT_FIELDS for name in r["fields"]):
            # The subnet collects router, DNS and NTP from the interface itself, and this value IS the interface address: sending it as well is refused by the
            # preview (`kea_autocollect_overrides`) and would be the same value anyway. Nothing to create.
            c.add(r["category"], r["source"], "not_needed", "autocollect_same", hints=r["hints"])
            continue
        c.add(r["category"], r["source"], r["verdict"], r["reason"], hints=r["hints"], targets=[c.sub(**r["fields"])] if r["fields"] and r["verdict"] != "manual" else [])
    # own options
    if o.winsserver:
        if all(_ip4(v) is not None for v in o.winsserver):
            _own_option(c, "winsserver", 44, "ipv4-address", ",".join(v.strip() for v in o.winsserver)).hints.append("wins_node_type")
        else:
            c.add("option", "winsserver", "manual", "invalid_address")
    for source, code in (("rootpath", 17), ("ldap", 95)):
        value = getattr(o, source)
        if value:
            if source == "rootpath" and not f.netboot:
                c.add("option", source, "not_needed", "netboot_off")
            elif _safe(value):
                _own_option(c, source, code, "string", value)
            else:
                c.add("option", source, "manual", "unsafe_characters")
    if o.interface_mtu:
        mtu = _uint(o.interface_mtu, 68, 65535)
        if mtu is None:
            c.add("option", "interface_mtu", "manual", "invalid_value")
        else:
            _own_option(c, "interface_mtu", 26, "uint16", str(mtu))
    if o.wpad:
        c.add("option", "wpad", "manual", "wpad_value_unknown")
    taken = {code for key, code in _OWN_CODES.items() if getattr(o, key)}
    for n, item in enumerate(f.numberoptions, 1):
        verdict, reason, fields = _number_option_kea(item)
        code = _uint(item.number, 1, 254)
        if code is not None and (code in taken or code in {r for r in _RESERVED_CODES if _own_in_use(o, r)}):
            verdict, reason, fields = "manual", "option_code_duplicate", {}
        if code is not None and verdict != "manual":
            taken.add(code)
        if verdict == "manual":
            added = c.add("option", "numberoptions", "manual", reason, ident=str(n), params={"code": str(item.number)[:8]})
            if reason == "invalid_option_code":
                _add_todo(c.run, c.key, "option", reason, added.id, "numberoptions", n)
        else:
            ref = f"kea_option:{c.key}:{code}"
            c.add("option", "numberoptions", verdict, reason, ident=str(n), params={"code": str(code)}, targets=[
                MigrationTarget(ref=ref, kind="kea_option", fields={**fields, "description": f"ISC {c.key} option {code}"}),
                MigrationTarget(ref=c.sref, kind="kea_subnet", refs={"option": [ref]})])
    # behaviour
    if f.ignoreuids:
        c.add("behaviour", "ignoreuids", "direct", "match_client_id_inverted", targets=[c.sub(**{"match-client-id": "0"})])
    _common_behaviour(c)


def _own_in_use(o: IscOptions, code: int) -> bool:
    """A code the option_data fields of this interface already fill (a number option with it would be a second value for the same option)."""
    fields = {3: o.gateway, 6: o.dnsserver, 15: o.domain, 42: o.ntpserver, 66: o.tftp, 67: o.bootfilename or o.filename, 119: o.domainsearchlist}
    return bool(fields.get(code))


def _common_behaviour(c: _Iface) -> None:
    """The rules that are the same for both targets: what no target can take over, failover, DDNS, OMAPI."""
    f = c.f
    for flag, source, reason in ((f.denyunknown, "denyunknown", "deny_unknown_clients"), (f.mac_filter, "mac_allow_deny", "mac_filter"),
                                 (f.staticarp, "staticarp", "static_arp"), (bool(f.minsecs), "minsecs", "min_secs"), (bool(f.netmask), "netmask", "netmask_override")):
        if flag:
            c.add("behaviour", source, "manual", reason)
    if f.failover:
        c.add("failover", "failover_peerip", "manual", "isc_failover")
    if f.ddns_enabled or f.ddns_domain or f.ddns_primary or f.ddns_keyname:
        c.add("ddns", "ddns", "manual", "ddns_key_required" if c.run.target == "kea" else "ddns_not_supported",
              params={"enabled": f.ddns_enabled, "domain": f.ddns_domain, "primary": f.ddns_primary, "key_name_set": bool(f.ddns_keyname), "algorithm": f.ddns_algorithm})
    if f.omapi:
        c.add("omapi", "omapi", "not_needed", "omapi_not_used")


def _identifier(m: IscStaticMap, v: _Verdict, mac: str, kea: bool) -> dict[str, str]:
    """The identifier fields of a reservation: MAC address and/or client identifier, by the rules of the target (Kea takes one of them)."""
    cid = m.cid.strip()
    cid_ok = bool(cid) and _HEX_COLON.match(cid) is not None
    out: dict[str, str] = {}
    if kea and mac:
        # Kea takes one of the two: the MAC address is the safer one (live L-A0: the plugin writes the client identifier as quoted text, and ISC falls back to the MAC
        # address when the client sends none: UNCHECKED); the client identifier is a hint, not a reason to leave the MAC address out
        if cid:
            v.hints.append("client_id_ignored")
    else:
        if cid and not cid_ok:
            v.note("manual", "client_id_not_hex")
        if cid_ok:
            out["client_id"] = cid.lower()
            if not mac:
                # a client identifier alone: live L-A0 showed that the plugin writes it as QUOTED TEXT (`option dhcp-client-identifier "01:00:..."`), so ISC compares ASCII text, while
                # Kea `client-id` wants hex bytes: a one-to-one take-over would never match, so the reservation is not moved (the operator decides, e.g. the hex form of the text)
                v.note("manual", "client_id_unverified")
    if m.mac and not mac and cid:
        v.hints.append("mac_invalid_dropped")
    if mac:
        out["hw_address" if kea else "hwaddr"] = mac
    if m.mac and not mac and not cid:
        v.note("manual", "invalid_mac")
    if not m.mac and not cid:
        v.note("manual", "no_identifier")
    return out


def _staticmap(c: _Iface, n: int, m: IscStaticMap) -> None:
    run, f, kea = c.run, c.f, c.run.target == "kea"
    v, ident = _Verdict(), str(n)
    mac = _mac(m.mac)
    ip = _ip4(m.ipaddr) if m.ipaddr else None
    c.stats.total += 1
    c.stats.with_client_id += bool(m.cid)
    ids = _identifier(m, v, mac, kea)
    fields: dict[str, str] = {}
    if not m.ipaddr:
        # Live 1.44 (LBC-4): OPNsense 26.7.10 refuses a Kea reservation without an address ("Address not in specified subnet"), so for Kea it is never in the
        # batch (manual: the person adds an address in ISC or creates it by hand). A dnsmasq host without an address is valid (MAC and name only).
        v.note("manual" if kea else "adapted", "reservation_without_ip")
        c.stats.without_ip += 1
    elif ip is None:
        v.note("manual", "invalid_address")
    else:
        fields["ip_address" if kea else "ip"] = str(ip)
        if c.net is not None and ip not in c.net:
            v.note("manual", "reservation_ip_outside_subnet")
        if str(ip) in run.used_ips:
            v.note("manual", "duplicate_ip")
        run.used_ips.add(str(ip))
        if any(a <= int(ip) <= b for a, b in c.spans):
            c.stats.in_pool += 1
            v.hints.append("in_pool")
    if mac:
        if mac in c.macs_seen:
            v.note("manual", "duplicate_mac")
        c.macs_seen.add(mac)
    if m.hostname:
        if _safe(m.hostname):
            fields["hostname" if kea else "host"] = m.hostname
        else:
            v.note("manual", "unsafe_characters")
    if m.description:
        if _safe(m.description):
            fields["description" if kea else "descr"] = m.description
        else:
            v.note("adapted", "description_dropped")
    # conflicts with what the firewall already holds
    ex = run.ex
    twin = ex.kea_res_info.get(str(ip)) if kea and ip is not None else None
    already = bool(twin and mac and c.net is not None and twin == (str(c.net), mac))      # the same address, network and MAC address: it is there already (a second run of the wizard)
    if already:
        pass
    elif kea and ip is not None and str(ip) in ex.kea_res_ip:
        v.note("conflict", "reservation_exists_ip")
    elif kea and mac and c.net is not None and (str(c.net), mac) in ex.kea_res_mac and "client_id" not in ids:
        v.note("conflict", "reservation_exists_mac")
    elif not kea and ip is not None and str(ip) in ex.dns_ip:
        v.note("conflict", "host_exists_ip")
    elif not kea and mac and mac in ex.dns_mac:
        v.note("conflict", "host_exists_mac")
    if kea and c.net is None:
        v.note("manual", "subnet_unknown")
    ref = f"{'kea_reservation' if kea else 'dhcp_host'}:{c.key}:{n}"
    target = MigrationTarget(ref=ref, kind="kea_reservation" if kea else "dhcp_host", fields={**fields, **ids})
    if kea:
        target.refs["subnet"] = [f"existing:{c.sub_conflict}" if c.sub_conflict else c.sref]
    if already and v.verdict in ("direct", "adapted"):
        v.verdict, v.reason = "not_needed", "reservation_already_present"        # nothing to create, nothing to overwrite: a second run must not make a duplicate
    keep = v.verdict in ("direct", "adapted")
    other_mac = bool(mac) and len(run.mac_interfaces.get(mac, ())) > 1
    c.stats.mac_on_other_interface += other_mac
    if other_mac:
        v.hints.append("mac_on_several_interfaces")
    main = c.add("staticmap", "staticmap", v.verdict, v.reason, hints=v.hints, ident=ident, params={"n": n}, targets=[target] if keep else [],
                 subject=MigrationSubject(mac=m.mac, client_id=m.cid, address=m.ipaddr, hostname=m.hostname))
    if kea and not m.ipaddr:
        _add_todo(run, c.key, "staticmap", "reservation_without_ip", main.id, "staticmap", n, m.hostname)       # H5 (d): the name from the configuration, not from the leases
    # the assignment's own options: mapped ones are option_data of the reservation, every other one is manual (UNCHECKED which Kea accepts per reservation)
    o = m.opts
    own = False
    if kea:
        for r in _kea_rows(o, "staticmap_option", "staticmap_option"):
            own = True
            ok = r["verdict"] != "manual" and bool(r["fields"])
            verdict, reason = (v.verdict, v.reason) if (RANK[v.verdict] > RANK[r["verdict"]] or v.verdict == "not_needed") and not keep else (r["verdict"], r["reason"])   # an option of an assignment that does not move is as bad as it
            opt = c.add("staticmap_option", r["source"], verdict, reason, hints=r["hints"], ident=ident,
                        params={"n": n}, targets=[MigrationTarget(ref=ref, kind="kea_reservation", fields=r["fields"])] if ok and keep else [])
            opt.depends_on = [main.id]          # an option of an assignment is nothing without it (stage 2 drops it with the assignment)
        pending = [k for k in _STATICMAP_UNMAPPED if getattr(o, k)]
    else:
        pending = [k for k in (*_ARCH_FILES, "gateway", "dnsserver", "ntpserver", "domain", "domainsearchlist", "tftp", "bootfilename", "filename", "nextserver",
                               *_STATICMAP_UNMAPPED) if getattr(o, k)]
    for key in pending:
        own = True
        c.add("staticmap_option", key, "manual", "staticmap_option_not_mapped", ident=ident, params={"n": n})
    if m.arp_static:
        own = True
        c.add("staticmap_option", "arp_table_static_entry", "manual", "static_arp_entry", ident=ident, params={"n": n})
    c.stats.with_own_options += own


# ── dnsmasq (second target) ───────────────────────────────────────────────────────────────────────────────────────────────────────
def _dns_option(c: _Iface, source: str, code: int, value: str, verdict: str = "direct", reason: str = "", ident: str = "") -> MigrationItem:
    ref = f"dhcp_option:{c.key}:{code}"
    return c.add("option", source, verdict, reason, ident=ident, targets=[MigrationTarget(ref=ref, kind="dhcp_option", fields={
        "type": "set", "option": str(code), "interface": c.key, "value": value, "description": f"ISC {c.key} option {code}"})])


def _dnsmasq_interface(c: _Iface) -> None:
    f, o, ex = c.f, c.f.opts, c.run.ex
    mask = str(c.net.netmask) if c.net is not None else ""
    if c.net is None:
        c.add("network", "interface_network", "manual", "interface_without_ipv4", params={"address_type": "none"})
    else:
        c.add("network", "interface_network", "not_needed", "dnsmasq_no_subnet_object")

    def range_item(source: str, first: str, last: str, ref: str, ident: str, adapted_reason: str = "") -> None:
        verdict, reason = _range_check(c, first, last)
        span = _span_of(first, last)
        if span:
            c.spans.append(span)
        if verdict == "direct" and (f.denyunknown or f.mac_filter or (source == "pool" and f.pools[int(ident) - 1].access_control)):
            verdict, reason = "manual", "access_control_lost"
        if span:
            if any(ifc == c.key and not (span[1] < a or b < span[0]) for ifc, a, b, _ in ex.dns_ranges):
                verdict, reason = "conflict", "range_exists"
        if verdict == "direct" and adapted_reason:
            verdict, reason = "adapted", adapted_reason
        targets = []
        if verdict in ("direct", "adapted"):
            targets = [MigrationTarget(ref=ref, kind="dhcp_range", fields={"interface": c.key, "start_addr": first.strip(), "end_addr": last.strip(),
                                                                         "subnet_mask": mask, "domain_type": "range"})]
            c.range_refs.append(ref)
        c.add("range" if source == "range" else "pool", source, verdict, reason, ident=ident, targets=targets, params={"n": int(ident)} if ident else {})

    if f.range_from or f.range_to:
        range_item("range", f.range_from, f.range_to, f"dhcp_range:{c.key}:0", "")
    for n, pool in enumerate(f.pools, 1):
        range_item("pool", pool.range_from, pool.range_to, f"dhcp_range:{c.key}:p{n}", str(n), "pool_options_lost" if _pool_differs(pool, f) else "pool_merged")
    if o.defaultleasetime:
        seconds = _uint(o.defaultleasetime, 1, 2**31 - 1)
        if seconds is None:
            c.add("lease_time", "defaultleasetime", "manual", "invalid_value")
        elif not c.range_refs:
            c.add("lease_time", "defaultleasetime", "manual", "dnsmasq_needs_range")
        else:
            c.add("lease_time", "defaultleasetime", "direct", targets=[MigrationTarget(ref=r, kind="dhcp_range", fields={"lease_time": str(seconds)}) for r in c.range_refs])
    if o.maxleasetime:
        c.add("lease_time", "maxleasetime", "manual", "dnsmasq_no_max_lifetime")
    if o.domain:
        if not (_DOMAIN.match(o.domain) and _safe(o.domain)):
            c.add("option", "domain", "manual", "invalid_value")
        elif not c.range_refs:
            c.add("option", "domain", "manual", "dnsmasq_needs_range")
        else:
            c.add("option", "domain", "direct", targets=[MigrationTarget(ref=r, kind="dhcp_range", fields={"domain": o.domain, "domain_type": "range"}) for r in c.range_refs])
    # options (DHCP option codes; dnsmasq takes the value as text, UNCHECKED how the OPNsense model passes it on)
    codes: set[int] = set()

    def option(source: str, code: int, value: str, verdict: str = "direct", reason: str = "", ident: str = "") -> MigrationItem:
        codes.add(code)
        return _dns_option(c, source, code, value, verdict, reason, ident)

    if o.gateway:
        if o.gateway.lower() == "none":
            option("gateway", 3, "", "direct", "gateway_none")
        elif _ip4(o.gateway) is None:
            c.add("option", "gateway", "manual", "invalid_address")
        else:
            option("gateway", 3, o.gateway.strip())
    for source, code, values in (("dnsserver", 6, o.dnsserver), ("ntpserver", 42, o.ntpserver), ("winsserver", 44, o.winsserver)):
        if values:
            if all(_ip4(v) is not None for v in values):
                item = option(source, code, ",".join(v.strip() for v in values))
                if source == "winsserver":
                    item.hints.append("wins_node_type")
            else:
                c.add("option", source, "manual", "invalid_address")
    if not o.dnsserver and c.net is not None and f.net_ip:
        # ISC sends the interface address as DNS server when none is set. dnsmasq does that only while it listens on port 53, and next to Unbound it usually does
        # not: without this option the clients would get no DNS server (UNCHECKED live).
        option("dnsserver", 6, f.net_ip, "adapted", "dns_default_dnsmasq").hints.extend(["isc_default_unchecked", "dnsmasq_dns_port"])
    if o.domainsearchlist:
        parts = _domains_ok(o.domainsearchlist)
        if parts:
            option("domainsearchlist", 119, ",".join(parts), "adapted", "domain_search_encoding")
        else:
            c.add("option", "domainsearchlist", "manual", "invalid_value")
    for source, code in (("rootpath", 17), ("ldap", 95)):
        value = getattr(o, source)
        if value:
            if source == "rootpath" and not f.netboot:
                c.add("option", source, "not_needed", "netboot_off")
            else:
                option(source, code, value, "adapted", "dnsmasq_option") if _safe(value) else c.add("option", source, "manual", "unsafe_characters")
    if o.interface_mtu:
        mtu = _uint(o.interface_mtu, 68, 65535)
        option("interface_mtu", 26, str(mtu), "adapted", "dnsmasq_option") if mtu is not None else c.add("option", "interface_mtu", "manual", "invalid_value")
    if o.wpad:
        c.add("option", "wpad", "manual", "wpad_value_unknown")
    # netboot -> one dhcp_boot
    boot_ref = f"dhcp_boot:{c.key}"
    boot_values = {v for v in (o.bootfilename, o.filename if f.netboot else "") if v}
    filename = next(iter(boot_values)) if len(boot_values) == 1 and _safe(next(iter(boot_values))) else ""
    if not f.netboot:
        for name in ("filename", "nextserver", *_ARCH_FILES):
            if getattr(o, name):
                c.add("boot", name, "not_needed", "netboot_off")
    boot_source = "bootfilename" if o.bootfilename else "filename"

    def boot(source: str, fields: dict[str, str]) -> None:
        c.add("boot", source, "direct", targets=[MigrationTarget(ref=boot_ref, kind="dhcp_boot", fields={"interface": c.key, **fields})])

    if boot_values:
        if len(boot_values) > 1:
            c.add("boot", boot_source, "manual", "boot_file_two_values")
        elif not filename:
            c.add("boot", boot_source, "manual", "unsafe_characters")
        else:
            boot(boot_source, {"filename": filename})
    for source, fields_of in (("tftp", lambda v: {"servername": v}), ("nextserver", lambda v: {"address": v})):
        value = getattr(o, source)
        if not value or (source == "nextserver" and not f.netboot):
            continue
        if source == "nextserver" and _ip4(value) is None:
            c.add("boot", source, "manual", "invalid_address")
        elif source == "tftp" and not _safe(value):
            c.add("boot", source, "manual", "unsafe_characters")
        elif not filename:
            # why there is no usable file name: two different ones (live L-A3, B-8: not "missing"), one that cannot be written, or none at all
            c.add("boot", source, "manual", "boot_file_two_values" if len(boot_values) > 1 else "unsafe_characters" if boot_values else "boot_filename_missing")
        else:
            boot(source, fields_of(value.strip()))
    for name in _ARCH_FILES:
        if getattr(o, name) and f.netboot:
            c.add("boot", name, "manual", "arch_specific_boot")
    for n, item in enumerate(f.numberoptions, 1):
        code = _uint(item.number, 1, 254)
        kind, value = item.type, item.value
        if code is None:
            added = c.add("option", "numberoptions", "manual", "invalid_option_code", ident=str(n), params={"n": n})
            _add_todo(c.run, c.key, "option", "invalid_option_code", added.id, "numberoptions", n)
        elif code in codes or _own_in_use(o, code):
            c.add("option", "numberoptions", "manual", "option_code_duplicate", ident=str(n), params={"code": str(code)})
        elif kind == "text" or kind == "string" or kind == "ip-address":
            if kind == "string" and len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
            if (kind == "ip-address" and _ip4(value) is None) or not _safe(value):
                c.add("option", "numberoptions", "manual", "invalid_value", ident=str(n), params={"code": str(code)})
            else:
                option("numberoptions", code, value.strip() if kind == "ip-address" else value, "direct", "", str(n))
        else:
            c.add("option", "numberoptions", "manual", "dnsmasq_option_encoding", ident=str(n), params={"code": str(code)})
    if f.ignoreuids:
        c.add("behaviour", "ignoreuids", "manual", "dnsmasq_ignore_clid_global")
    _common_behaviour(c)


# ── one interface, the whole configuration ────────────────────────────────────────────────────────────────────────────────────────
def _downgrade(c: _Iface, verdict: str, reason: str, kinds: tuple[str, ...]) -> None:
    """Every item that would put something into the subnet (or into a reservation of it) is as bad as the subnet: `kinds` are the target kinds that count. Without
    this the summary and the share of what moves would overstate it, and the merged targets would hold a subnet object without a network."""
    for item in c.items:
        if item.id != c.subnet_id and item.verdict in ("direct", "adapted") and any(t.kind in kinds for t in item.targets):
            item.verdict, item.reason, item.targets = verdict, reason, []


def _finish(c: _Iface) -> None:
    """Rules that need the finished item list: no usable network, an existing or overlapping Kea subnet, a subnet without a pool, dependencies."""
    kea = c.run.target == "kea"
    if c.net is None and c.f.enabled:
        for item in c.items:
            if item.verdict in ("direct", "adapted"):
                item.verdict, item.reason, item.targets = "manual", "subnet_unknown", []
    if kea and c.sub_conflict:
        # an equal subnet takes the reservations (they go into it, retargeted); an overlapping one takes nothing, reservations included
        _downgrade(c, "conflict", "kea_subnet_exists" if c.sub_exact else "kea_subnet_overlaps",
                   ("kea_subnet", "kea_option") if c.sub_exact else ("kea_subnet", "kea_option", "kea_reservation"))
    if kea:
        # A range or pool that cannot move, and none that can, leaves a Kea subnet that hands out nothing: the subnet is not creatable on its own (an outage
        # for every client of the interface), and neither is anything that goes into it.
        subnet = next((i for i in c.items if i.id == c.subnet_id), None)
        pools = [i for i in c.items if i.category in ("range", "pool")]
        if subnet is not None and subnet.verdict in ("direct", "adapted") and any(i.verdict in ("manual", "conflict") for i in pools) \
                and not any(i.verdict in ("direct", "adapted") for i in pools):
            subnet.verdict, subnet.reason, subnet.targets = "manual", "subnet_without_pool", []
            _downgrade(c, "manual", "subnet_without_pool", ("kea_subnet", "kea_option", "kea_reservation"))
        for item in c.items:
            if item.targets and item.id != c.subnet_id and not (c.sub_conflict and c.sub_exact and all(t.kind == "kea_reservation" for t in item.targets)):
                item.depends_on = [c.subnet_id, *item.depends_on]


def _has_data(f: IscInterface) -> bool:
    """The ISC section of the interface holds something that would have to move (a range, pools, assignments, any option)."""
    return bool(f.range_from or f.range_to or f.pools or f.staticmaps or f.numberoptions or f.opts != IscOptions())


def _no_dhcp_reason(run: _Run, f: IscInterface) -> str:
    """Why the interface has no DHCP after the move ("" = it has): its ISC checkbox is off (with data to move), the interface itself is switched off (what config.xml
    says, or the firewall's interface list) or has no link (the firewall's interface list; an interface it does not list is not judged)."""
    if not f.enabled:
        return "interface_disabled" if _has_data(f) else ""
    if f.iface_off:
        return "interface_off"
    state = run.ex.links.get(f.if_)
    if state is None:
        return ""
    return "interface_off" if not state[0] else ("interface_down" if state[1] in _NO_LINK else "")


def _build(run: _Run, f: IscInterface) -> MigrationInterface:
    c = _Iface(run, f)
    no_dhcp = _no_dhcp_reason(run, f)
    if not f.enabled and not no_dhcp:
        c.add("interface", "interface", "not_needed", "interface_disabled",
              params={"ranges": int(bool(f.range_from or f.range_to)), "pools": len(f.pools), "staticmaps": len(f.staticmaps)})
        c.stats.total = len(f.staticmaps)
    elif no_dhcp:
        # H5 (b): not moved, and the person is told what follows: no DHCP on this network after the switch (also without a link: the network is there, its clients are not)
        c.add("interface", "interface", "manual", no_dhcp, params={"ranges": int(bool(f.range_from or f.range_to)), "pools": len(f.pools), "staticmaps": len(f.staticmaps)})
        c.stats.total = len(f.staticmaps)
    else:
        (_kea_interface if run.target == "kea" else _dnsmasq_interface)(c)
        maps = f.staticmaps[:max(run.budget, 0)]
        run.budget -= len(maps)
        run.skipped += len(f.staticmaps) - len(maps)
        for n, m in enumerate(maps, 1):
            _staticmap(c, n, m)
        if len(f.staticmaps) > len(maps):
            c.stats.total += len(f.staticmaps) - len(maps)
        _finish(c)
    counts = {v: 0 for v in VERDICTS}
    for item in c.items:
        counts[item.verdict] += 1
    vips = [v for v in run.ex.vips.get(c.key, []) if c.net is not None and ipaddress.IPv4Address(v.address) in c.net] if run.target == "kea" and f.enabled and not no_dhcp else []
    return MigrationInterface(key=c.key, label=f.label, enabled=f.enabled, network=str(c.net) if c.net is not None else "", address=f.net_ip if c.net is not None else "",
                              vips=vips, no_dhcp=no_dhcp, items=c.items, counts=counts, staticmaps=c.stats)


def plan(isc: IscConfig, target: str, existing: HostNetwork | None = None) -> MigrationReport:
    """The report for moving `isc` to `target` ("kea" or "dnsmasq"). `existing` is what the firewall already holds (None: conflicts are not checked)."""
    if target not in ("kea", "dnsmasq"):
        raise ValueError("target must be kea or dnsmasq")
    run = _Run(target=target, ex=_existing(existing, target), budget=MAX_PLAN_STATICMAPS)
    for f in isc.interfaces:
        if f.enabled:
            for m in f.staticmaps:
                mac = _mac(m.mac)
                if mac:
                    run.mac_interfaces.setdefault(mac, set()).add(f.if_)
    interfaces = [_build(run, f) for f in isc.interfaces]
    summary = {v: 0 for v in VERDICTS}
    categories: dict[str, dict[str, int]] = {}
    reasons: dict[str, int] = {}
    for iface in interfaces:
        for item in iface.items:
            summary[item.verdict] += 1
            categories.setdefault(item.category, {v: 0 for v in VERDICTS})[item.verdict] += 1
            if item.reason and item.verdict in ("adapted", "manual", "conflict"):
                reasons[item.reason] = reasons.get(item.reason, 0) + 1
    enabled = [f for f in isc.interfaces if f.enabled]
    s = MigrationStats(
        interfaces=len(isc.interfaces), interfaces_no_dhcp=sum(1 for i in interfaces if i.no_dhcp), enabled_interfaces=len(enabled), interfaces_without_ipv4=sum(1 for i in interfaces if i.enabled and not i.network),
        ranges=sum(1 for f in enabled if f.range_from or f.range_to), pools=sum(len(f.pools) for f in enabled),
        staticmaps=sum(len(f.staticmaps) for f in enabled), staticmaps_skipped=run.skipped,
        staticmaps_in_pool=sum(i.staticmaps.in_pool for i in interfaces), staticmaps_without_ip=sum(i.staticmaps.without_ip for i in interfaces),
        staticmaps_with_own_options=sum(i.staticmaps.with_own_options for i in interfaces), staticmaps_with_client_id=sum(i.staticmaps.with_client_id for i in interfaces),
        macs_on_several_interfaces=sum(1 for ifs in run.mac_interfaces.values() if len(ifs) > 1),
        failover_interfaces=sum(1 for f in enabled if f.failover), ddns_interfaces=sum(1 for f in enabled if f.ddns_enabled or f.ddns_domain or f.ddns_primary or f.ddns_keyname))
    notes = ["isc_eol"]
    if s.interfaces_no_dhcp:
        notes.append("no_dhcp_after")             # H5 (b): some interface has ISC data and will have no DHCP after the move
    if target == "dnsmasq":
        notes.append("dnsmasq_no_lease_sync")
    if not run.ex.checked:
        notes.append("conflicts_not_checked")
    if run.skipped:
        notes.append("assignments_truncated")
    if any(f.truncated for f in isc.interfaces):
        notes.append("source_truncated")
    if len(enabled) > 1:
        notes.append("isc_other_interfaces")      # live 1.44 (LD-1): ISC holds UDP *:67 while it runs on ANY interface, so the target can start only when all are off
    if target == "kea" and any(t.kind == "kea_option" for i in interfaces for item in i.items for t in item.targets):
        notes.append("kea_options_unrequested")   # live 1.44 (LD-6): an own Kea option reaches every client of the subnet, ISC sent only what the client asked for
    return MigrationReport(target=target, interfaces=interfaces, summary=summary, categories=categories, reasons=reasons, stats=s, todo=run.todo, todo_total=run.todo_total, notes=notes)


def merge_targets(items) -> list[MigrationTarget]:
    """The objects stage 2 would create from `items`: the targets with the same `ref` are parts of one object. `pools` of the same subnet are joined (one per
    line); every other field set twice to different values is a bug of the mapping and raises."""
    merged: dict[str, MigrationTarget] = {}
    for item in items:
        for t in item.targets:
            m = merged.setdefault(t.ref, MigrationTarget(ref=t.ref, kind=t.kind))
            for key, value in t.fields.items():
                if key == "pools" and key in m.fields:
                    m.fields[key] += "\n" + value
                elif key in m.fields and m.fields[key] != value:
                    raise ValueError(f"{t.ref}: field {key} set twice to different values")
                else:
                    m.fields[key] = value
            for key, refs in t.refs.items():
                m.refs[key] = list(dict.fromkeys([*m.refs.get(key, []), *refs]))
    return list(merged.values())


def redact(report: MigrationReport) -> MigrationReport:
    """The report for a caller without `hosts.leases`: the items of static assignments (MAC addresses, names, addresses) are gone, and so are the host names in the
    "to do by hand" list (`<source> #<n>` instead); every number stays."""
    out = report.model_copy(deep=True)
    numbers = {i.id: i.params.get("n") for iface in out.interfaces for i in iface.items if i.category in PERSONAL_CATEGORIES}
    for iface in out.interfaces:
        iface.items = [i for i in iface.items if i.category not in PERSONAL_CATEGORIES]
    for entry in out.todo:
        if entry.named:                                  # the host name of an assignment is personal like its MAC address: source and number instead (P-1)
            entry.name, entry.named = f"{entry.category} #{numbers.get(entry.item_id, '?')}", False
    out.details_hidden = True
    return out


def strip_values(report: MigrationReport) -> MigrationReport:
    """The report for a caller without `hosts.prepare`: the proposed target objects are gone. They hold the VALUES of the configuration (boot file, TFTP server,
    root path, LDAP URL, free-text options: a provisioning URL can carry credentials), which no other route shows below that right. Verdicts, reasons, hints, the
    names of the elements and every number stay."""
    out = report.model_copy(deep=True)
    for iface in out.interfaces:
        for item in iface.items:
            item.targets = []
    out.values_hidden = True
    return out


# ── Stage 2: the report as a batch change (P2-20) ─────────────────────────────────────────────────────────────────────────────────
BATCH_ROWS = 100                 # the most rows of one batch change (P2-06); more objects are planned by the next call
ISC_MAX_AGE_S = 300              # the plan is made from the ISC configuration as read at that moment: after this long it is read again
SKIPPED_SHOWN = 300              # the answer lists at most this many elements that are not in the batch (the rest is counted)
_UUID = re.compile(r"^[0-9a-fA-F-]{36}\Z")
_REQUIRED = {"kea_subnet": ("subnet",), "kea_option": ("code", "encoding", "data", "description")}


POOLS_MAX_CHARS = 255            # the change flow refuses a longer text in a field (`network_change_service.validate_fields`): the pools of a subnet are one such text


def fingerprint(report: MigrationReport) -> str:
    """A short digest of what a caller sees of the report: the interfaces, every item's id, verdict and reason and, for an assignment, who it is (MAC address, client
    id, address). The ids of the assignments count them in the file, so after the ISC configuration changed the same id may mean another assignment: a plan asks
    for the digest of the report its ids came from and refuses a different one. Values of options and targets are not part of it."""
    digest = hashlib.sha256()
    for iface in report.interfaces:
        digest.update(f"I\x1f{iface.key}\x1f{iface.network}\x1f{int(iface.enabled)}\x1f{iface.address}\x1f{iface.no_dhcp}\x1f{','.join(v.address for v in iface.vips)}\n".encode())
        for item in iface.items:
            who = item.subject
            digest.update("\x1f".join([item.id, item.verdict, item.reason, who.mac if who else "", who.client_id if who else "", who.address if who else ""]).encode() + b"\n")
    return digest.hexdigest()[:32]


def _too_long(obj: MigrationTarget) -> bool:
    return obj.kind == "kea_subnet" and len(obj.fields.get("pools", "")) > POOLS_MAX_CHARS


def _object_problem(obj: MigrationTarget) -> bool:
    """True when a merged object would be created without what makes it that object: a reservation without MAC address AND without client id (or with both),
    a subnet without a network, an option without code, encoding, data or description. Items whose parts get here without their main item (the person ticked
    an option of an assignment but not the assignment) end up in this check as well."""
    if obj.kind == "kea_reservation":
        return bool(obj.fields.get("hw_address")) == bool(obj.fields.get("client_id"))
    return any(not obj.fields.get(name) for name in _REQUIRED.get(obj.kind, ()))


class OverrideError(ValueError):
    """The address chosen for DNS or router of a subnet is refused (H5 a): `reason` is `not_in_network` (neither the interface address nor a virtual IP of its network,
    or not an IPv4 address), `not_applicable` (ISC sets this value to something else than the interface address: the choice would overwrite it) or `interface_mismatch`
    (an entry for another interface than the one planned). The route answers 422."""
    def __init__(self, interface: str, reason: str, which: str) -> None:
        super().__init__(f"{which} override of {interface}: {reason}")
        self.interface, self.reason, self.which = interface, reason, which


_ROUTERS, _DNS, _NTP, _AUTO = KEA_FIELD["gateway"], KEA_FIELD["dnsserver"], KEA_FIELD["ntpserver"], "option_data_autocollect"


def _checked_override(iface: MigrationInterface, interface: str, override: dict[str, str] | None, which: str) -> str | None:
    """The address of `override` for this interface, validated: an IPv4 address that is the interface's own address or one of its virtual IPs (the table of the
    report, which was read a moment ago). None when there is no choice."""
    if not override:
        return None
    if set(override) != {interface}:
        raise OverrideError(interface, "interface_mismatch", which)
    ip = _ip4(override[interface])
    if ip is None or not iface.network or str(ip) not in {iface.address, *(v.address for v in iface.vips)}:
        raise OverrideError(interface, "not_in_network", which)
    return str(ip)


def _apply_overrides(iface: MigrationInterface, subnet: MigrationTarget, dns: str | None, gateway: str | None) -> None:
    """DNS server and router of the subnet as chosen (a virtual IP instead of the interface address). Only where ISC sends the interface address today (an empty list
    or the address itself): a value ISC sets to something else is not ours to overwrite. A subnet that collects its values by itself (`option_data_autocollect` 1)
    would overwrite the choice at the next save of the Kea settings (F-5), so the choice switches it off and writes the three values it would have collected."""
    fields, own = subnet.fields, iface.address
    chosen = {name: value for name, value in ((_DNS, dns), (_ROUTERS, gateway)) if value is not None and value != own}
    if not chosen:
        return
    auto = fields.get(_AUTO) == "1"
    for name in chosen:
        if not (auto or fields.get(name) == own):
            raise OverrideError(iface.key, "not_applicable", "dns" if name == _DNS else "gateway")
    if auto:
        fields[_AUTO] = "0"
        fields[_ROUTERS], fields[_DNS] = own, own
        item = next((i for i in iface.items if i.id == f"{iface.key}/network/subnet"), None)
        if item is not None and "autocollect_adds_ntp" not in item.hints:
            fields[_NTP] = own         # ISC sent the interface address as NTP server explicitly: the collection would have kept it
    fields.update(chosen)


KEA_ENABLED, KEA_INTERFACES = "general.enabled", "general.interfaces"      # the fields of the settings row of ``to_batch(enable_kea=...)`` (kea_settings_guard.ENABLED / INTERFACES)


def to_batch(report: MigrationReport, interface: str, selected: list[str] | None = None, *, max_rows: int = BATCH_ROWS,
             dns_override: dict[str, str] | None = None, gateway_override: dict[str, str] | None = None, enable_kea: list[str] | None = None) -> MigrationBatchPlan:
    """The Kea objects of ONE ISC interface as the rows of a batch change, in the order the objects need each other: own options, then the subnet (its
    `option` field names the options as `$ref:<row>`), then the reservations (`subnet` is `$ref:<row of the subnet>`, or the uuid of the Kea subnet that exists
    already). Only what the report says moves (`direct`, `adapted`) and what the person ticked (`selected` None: everything, but the assignments that were not
    verified against a live Kea). `conflict` and `manual` never go in; an element whose dependency is not in the batch is dropped with it, and so is one of the
    objects it would build if that cannot be made whole. At most `max_rows` rows: what does not fit is `remaining` (reservations only) and is planned by the
    next call, after this batch exists. Pure; the report decides what is there already (`not_needed`, `reservation_already_present`), so a second run plans
    only what is missing. A report without the assignments (`details_hidden`) plans no reservation.
    ``enable_kea`` (1.45 K2; the interfaces Kea serves now, [] for none; None = the batch does not switch Kea on): the batch ends with the row that switches Kea on
    for this interface (``kea_settings``: `general.enabled` 1 and the interfaces it serves plus this one), so that the objects and the switch are ONE approved change.
    Only when this batch holds the last objects (`remaining` 0) and has any; the batch change judges the row with the protection of the Kea settings (ISC off, ...)."""
    if report.target != "kea":
        raise ValueError("only the Kea target can be planned")
    iface = next((i for i in report.interfaces if i.key == interface), None)
    if iface is None:
        raise KeyError(interface)
    by_id = {i.id: i for i in iface.items}
    explicit = selected is not None
    wanted = set(selected or [])
    unknown = sum(1 for sid in wanted if sid not in by_id)
    reasons: dict[str, str] = {}            # id -> why it is not in the batch
    chosen: dict[str, MigrationItem] = {}
    for item in iface.items:
        if item.verdict not in ("direct", "adapted"):
            if item.verdict != "not_needed":
                reasons[item.id] = item.reason or item.verdict
            continue
        if not item.targets:
            reasons[item.id] = "no_target"
        elif explicit and item.id not in wanted:
            reasons[item.id] = "not_selected"
        else:
            chosen[item.id] = item

    def settle() -> list[MigrationTarget]:
        """Drops what cannot stand (a dependency that is not in, an object that cannot be made whole) until nothing changes; returns the merged objects."""
        while True:
            for item_id in [i for i, it in chosen.items() if any(dep not in chosen for dep in it.depends_on)]:
                reasons[item_id] = "dependency_missing"
                del chosen[item_id]
            objects = merge_targets(chosen.values())
            long = {o.ref for o in objects if _too_long(o)}
            bad = {o.ref for o in objects if _object_problem(o)} | long
            if not bad:
                return objects
            for item_id in [i for i, it in chosen.items() if any(t.ref in bad for t in it.targets)]:
                reasons[item_id] = "pools_too_long" if any(t.ref in long for t in chosen[item_id].targets) else "incomplete_object"
                del chosen[item_id]

    objects = settle()
    options = [o for o in objects if o.kind == "kea_option"]
    subnets = [o for o in objects if o.kind == "kea_subnet"]
    reservations = [o for o in objects if o.kind == "kea_reservation"]
    dns_ip = _checked_override(iface, interface, dns_override, "dns")
    gateway_ip = _checked_override(iface, interface, gateway_override, "gateway")
    notes: list[str] = []
    if dns_ip is not None or gateway_ip is not None:
        mine = next((o for o in subnets if o.ref == f"kea_subnet:{interface}"), None)
        if mine is None:
            notes.append("override_not_used")        # the subnet is not in this batch (exists already, not ticked): there is nothing to set the choice on
        else:
            _apply_overrides(iface, mine, dns_ip, gateway_ip)
            notes += [n for n, v in (("dns_override_applied", dns_ip), ("gateway_override_applied", gateway_ip)) if v is not None and v != iface.address]
    ids_of: dict[str, list[str]] = {}
    for item in chosen.values():
        for t in item.targets:
            ids_of.setdefault(t.ref, []).append(item.id)
    rows: list[MigrationBatchRow] = []
    items: list[dict] = []
    position: dict[str, int] = {}

    def add(obj: MigrationTarget, fields: dict[str, str]) -> None:
        position[obj.ref] = len(items)
        items.append({"kind": obj.kind, "action": "add", "fields": fields})
        rows.append(MigrationBatchRow(index=len(rows), kind=obj.kind, item_ids=sorted(set(ids_of.get(obj.ref, [])))))

    spare = 1 if enable_kea is not None else 0        # the row of the switch is kept free
    if len(options) + len(subnets) + spare >= max_rows:
        raise ValueError("a subnet with more own options than a batch can hold")
    for obj in options:
        add(obj, dict(obj.fields))
    for obj in subnets:
        fields = dict(obj.fields)
        links = [f"$ref:{position[r]}" for r in obj.refs.get("option", []) if r in position]
        if links:
            fields["option"] = ",".join(links)
        add(obj, fields)
        if not fields.get("pools"):
            notes.append("subnet_without_pools")
        if fields.get("option_data_autocollect") == "1":
            notes.append("autocollect_filled_on_save")
    resolvable: list[tuple[MigrationTarget, str]] = []
    for obj in reservations:
        target = obj.refs.get("subnet", [""])[0]
        if target.startswith("existing:") and _UUID.match(target[9:]):
            resolvable.append((obj, target[9:]))
        elif target in position:
            resolvable.append((obj, f"$ref:{position[target]}"))
        else:
            for item_id in ids_of.get(obj.ref, []):
                reasons[item_id] = "dependency_missing"        # its subnet is neither in this batch nor on the firewall
    for obj, subnet in resolvable[:max(max_rows - len(items) - spare, 0)]:
        add(obj, {**obj.fields, "subnet": subnet})
    remaining = max(len(resolvable) - (len(items) - len(options) - len(subnets)), 0)
    enables = False
    if enable_kea is not None:
        if items and remaining == 0:
            items.append({"kind": "kea_settings", "action": "set",
                          "fields": {KEA_ENABLED: "1", KEA_INTERFACES: ",".join(sorted({*enable_kea, interface}))}})
            rows.append(MigrationBatchRow(index=len(rows), kind="kea_settings", item_ids=[]))
            enables = True
            notes.append("kea_switched_on_by_batch")
        elif items:
            notes.append("kea_switch_on_later")         # more reservations come in the next batch: the switch is the last row of the LAST one
    counts: dict[str, int] = {}
    for it in items:
        counts[it["kind"]] = counts.get(it["kind"], 0) + 1
    if any(i.enabled and i.key != interface for i in report.interfaces):
        notes.append("isc_other_interfaces")      # live 1.44 (LD-1): Kea gets no socket while ISC runs on any interface; the others lose DHCP when Kea starts
    if options:
        notes.append("kea_options_unrequested")   # live 1.44 (LD-6)
    if any(reason == "kea_subnet_exists" and by_id[i].category != "network" for i, reason in reasons.items() if i in by_id):
        notes.append("subnet_exists_items_left_out")      # a first run that was taken back half-way, or a subnet made by hand: what belongs into it is left out, not made up
    skipped = [MigrationSkipped(id=i, category=by_id[i].category, source=by_id[i].source, verdict=by_id[i].verdict, reason=reason)
               for i, reason in reasons.items() if i in by_id]
    return MigrationBatchPlan(
        items=items, rows=rows, counts=counts, remaining=remaining,
        already_present=sum(1 for i in iface.items if i.verdict == "not_needed" and i.reason == "reservation_already_present" and i.category == "staticmap"),
        skipped=skipped[:SKIPPED_SHOWN], skipped_total=len(skipped), unknown_selected=unknown, notes=list(dict.fromkeys(notes)),
        reservations_hidden=report.details_hidden, enables_kea=enables)
