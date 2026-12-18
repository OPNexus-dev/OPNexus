"""1.46 V4: the IPv6 and router advertisement (RA) fields of a dnsmasq DHCP range, with their rules.

Fields (``OPNsense/Dnsmasq/Dnsmasq.xml`` of opnsense/core 26.7.10, ``dhcp_ranges.range``; rules in ``Dnsmasq.php`` ``performValidation``, lines 174-335;
what each field writes in ``service/templates/OPNsense/Dnsmasq/dnsmasq.conf``, lines 208-265; the help of the firewall's own form in
``mvc/app/controllers/OPNsense/Dnsmasq/forms/dialogDHCPrange.xml``):

    constructor         InterfaceField. IPv6 only; the range is then a partial address (``::1000``): dnsmasq adds the prefix of the interface.
                        The firewall refuses it for an IPv4 start address and when start or end do not begin with ``::``.
    mode                OptionField, multiple, the one value ``static``. ``static`` takes a start address only (no end, no subnet mask); without
                        ``static`` an IPv4 range needs an end address. Valid for IPv4 ranges as well.
    prefix_len          IntegerField 1..64, IPv6 only; with an RA mode it must be 64 (the firewall refuses less).
    ra_mode             OptionField, multiple: ra-only, slaac, ra-names, ra-stateless, ra-advrouter, off-link. Needs an interface. Several only as
                        {ra-names, slaac}, {ra-names, ra-stateless}, {slaac, ra-stateless} or all three of these.
    ra_priority         OptionField: normal (empty), high, low.
    ra_mtu, ra_interval, ra_router_lifetime
                        IntegerField WITHOUT bounds in the model. ``ra-param`` is written only when ``ra_mode`` AND ``interface`` are set (template
                        line 257); an empty interval becomes 60, an empty lifetime 1200.

The bounds of the three numbers are OPNexus's own and STRICTER than the model (decision E10 of the 1.46 design): the model accepts any number and a value
dnsmasq or a client cannot use would silence or detach the IPv6 clients of the network. They come from the RFCs, not from OPNsense:
    ra_mtu               1280..65535   (RFC 8200: the smallest MTU of an IPv6 link is 1280)
    ra_interval          4..1800 s     (RFC 4861 4.2 and 6.2.1: MaxRtrAdvInterval)
    ra_router_lifetime   0 or the interval..9000 s (RFC 4861 4.2: AdvDefaultLifetime; 0 = "this router is NOT a default router")

The verdicts of ``assess`` (``read`` makes the reads they need; nothing here writes):

    risk    dnsmasq_ra_router_lifetime_zero   the lifetime becomes 0: the IPv6 clients of the network drop this firewall as their default router
    risk    dnsmasq_ra_mode_change            the RA mode of an existing range changes: clients get (or lose) addresses and routes another way
    risk    dnsmasq_ra_with_radvd             a second RA source on the interface: an enabled radvd entry sends there too (the clients take the two
                                              apart as two routers, and the lifetimes and flags of the one can undo the other)
    risk    dnsmasq_ra_with_track6            the interface follows a delegated prefix (radvd then sends there unless an override is set)
    risk    dnsmasq_v6_with_isc6              ISC DHCPv6 is set up: two DHCPv6 servers on UDP 547 (UNCHECKED live, see below)
    risk    dnsmasq_v6_state_unknown          Kea DHCPv6 or ISC DHCPv6 could not be read: whether the new range finds UDP 547 free is open
    block   dnsmasq_v6_with_kea6              a new IPv6 range while Kea DHCPv6 is on (decision E9: blocked until the live measurement; for IPv4 it is
                                              live-proven that dnsmasq binds *:67 and Kea then gets no socket, LBC-1)
    warning dnsmasq_ra_lifetime_ha            an interface with a CARP address: a long lifetime keeps clients on a dead router for that long
    warning dnsmasq_ra_without_enable         an RA mode is set while ``dhcp.enable_ra`` is off: whether dnsmasq sends RA then is not verified (live)
    warning dnsmasq_ra_rdnss_firewall         RA becomes active and no DHCP option 23 is set: the clients take this firewall as their DNS server
    warning dnsmasq_ra_radvd_unknown          radvd could not be read: a second RA source cannot be ruled out
    warning dnsmasq_ra_fields_ignored_v4      an RA field on an IPv4 range: the firewall writes it only for IPv6
    warning dnsmasq_ra_params_need_mode       priority, MTU, interval or lifetime without an RA mode: written only together with a mode
    risk    dnsmasq_range_interface_not_listened   (1.46 live fix F3, IPv4 and IPv6 ranges) the range names an interface that is not in the interface list of the dnsmasq
                                              settings (`interface`): dnsmasq does not listen there and the range does nothing. An EMPTY list means all interfaces: the
                                              template ``dnsmasq.conf`` writes the `interface=` line only ``{% if dnsmasq.interface %}`` (core 26.7.10, lines 13-18), and
                                              dnsmasq listens everywhere without it (dnsmasq(8), `--interface`). Seen live: no RA frame at all on an interface outside
                                              the list. The list is a core switch OPNexus does not write, so the text says where to change it. No verdict when the list
                                              cannot be read.

UNCHECKED against a live firewall until the live step of V4 (list "to check" of 1.46): that dnsmasq DHCPv6 and Kea DHCPv6 cannot share UDP 547 (the
reason for the block), that ``ra_mode`` sends RA without ``dhcp.enable_ra``, that a lifetime of ``0`` is written (and not replaced by the default 1200),
the constructor range on a real prefix, the label ``Track Interface`` of the interface type (the read of track6 goes by it), the service id ``dhcpd6``
of ISC DHCPv6 (plugin os-isc-dhcp ``dhcpd.inc``: ``dhcpd_services`` registers the name ``dhcpd6`` only while it is enabled).
LIVE (test A, F6): that last assumption was WRONG. ``dhcpd_dhcpv6_enabled`` is also true for an interface of the type "Track Interface" without an override, so the service
is listed (`running: 0`) on a firewall that has no ISC DHCPv6 set up at all. "Listed" is therefore no evidence: ``_isc6_set_up`` now asks for a RUNNING dhcpd6 (the list
has no `enabled` column: its rows are id, name, description, locked, running).
"""
from __future__ import annotations

import asyncio
import ipaddress
import re

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import opnsense_client
from app.services.network_kinds_core import flatten, memoized
from app.services.network_kinds_core import risk as _risk
from app.services.opnsense_client import OpnsenseAPIError

CONSTRUCTOR, MODE, PREFIX_LEN = "constructor", "mode", "prefix_len"
RA_MODE, RA_PRIORITY, RA_MTU, RA_INTERVAL, RA_LIFETIME = "ra_mode", "ra_priority", "ra_mtu", "ra_interval", "ra_router_lifetime"
RA_PARAMS = (RA_PRIORITY, RA_MTU, RA_INTERVAL, RA_LIFETIME)
RA_FIELDS = (RA_MODE, *RA_PARAMS)
FIELDS = {CONSTRUCTOR, MODE, PREFIX_LEN, *RA_FIELDS}
# The fields that hold a list (a comma separated text here, a set on the firewall): read back in the firewall's order, so a change is verified by the entries.
LIST_FIELDS = (MODE, RA_MODE)

# The values of the two option lists, in the order of the model (the firewall reads them back in this order).
MODES = ("static",)
RA_MODES = ("ra-only", "slaac", "ra-names", "ra-stateless", "ra-advrouter", "off-link")
RA_COMBINATIONS = (frozenset({"ra-names", "slaac"}), frozenset({"ra-names", "ra-stateless"}), frozenset({"slaac", "ra-stateless"}),
                   frozenset({"ra-names", "slaac", "ra-stateless"}))
PRIORITIES = ("high", "low")
PREFIX_MAX = 64
MTU_RANGE = (1280, 65535)
INTERVAL_RANGE = (4, 1800)
LIFETIME_MAX = 9000
# What the template writes for an empty interval and an empty lifetime (dnsmasq.conf of the firewall, line 259).
DEFAULT_INTERVAL, DEFAULT_LIFETIME = 60, 1200
# A lifetime above this many intervals keeps clients on a router that has gone (the help of the firewall's form recommends interval 10 / lifetime 30 for HA).
HA_LIFETIME_FACTOR = 3
_NUMBER = re.compile(r"(?:0|[1-9][0-9]{0,4})")      # ASCII digits, no leading zero, at most 99999


def tokens(text: str | None) -> list[str]:
    """The entries of a list field (comma or blank separated), each once, in the order given."""
    seen: list[str] = []
    for part in re.split(r"[,\s]+", text or ""):
        if part and part not in seen:
            seen.append(part)
    return seen


def normalize(values: dict) -> dict:
    """The list fields in one form: the entries once each, in the order of the model (what the firewall reads back), unknown entries last (``validate`` refuses them)."""
    out = dict(values)
    for name, order in ((MODE, MODES), (RA_MODE, RA_MODES)):
        if name in out:
            entries = tokens(out[name])
            out[name] = ",".join(sorted(entries, key=lambda e: (order.index(e) if e in order else len(order), e)))
    return out


def is_v6(start_addr: str | None) -> bool:
    """What the firewall calls an IPv6 range: the start address holds a colon (``Dnsmasq.php``, ``strpos(start_addr, ':')``)."""
    return ":" in (start_addr or "")


def _number(text: str, low: int, high: int) -> bool:
    return _NUMBER.fullmatch(text) is not None and low <= int(text) <= high


def validate(merged: dict, net, touched: set[str] | None) -> None:
    """What the firewall would refuse with a bare 502 (the rules of ``Dnsmasq.php``) and the bounds of OPNexus, as a 422 with the field name.
    ``merged`` = the range as it will be, ``touched`` = the fields the change sends (None = an add: everything is judged), so an unrelated edit of a range
    that was already wrong is not blocked for it."""
    def concerns(*names: str) -> bool:
        return touched is None or bool(touched.intersection(names))

    def wrong(name: str) -> None:
        raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=name)

    start, end = (merged.get("start_addr") or "").strip(), (merged.get("end_addr") or "").strip()
    v6 = is_v6(start)
    constructor, interface = merged.get(CONSTRUCTOR, "").strip(), merged.get("interface", "").strip()
    if constructor and concerns(CONSTRUCTOR, "start_addr", "end_addr"):
        if start and not v6:
            wrong(CONSTRUCTOR)                 # "A constructor can only be configured for ipv6."
        if not start.startswith("::"):
            wrong("start_addr")                # "A constructor expects a partial address (e.g. ::1)."
        if end and not end.startswith("::"):
            wrong("end_addr")
    known = {i.identifier for i in getattr(net, "interfaces", []) if i.identifier}
    if constructor and concerns(CONSTRUCTOR) and known and constructor not in known:
        wrong(CONSTRUCTOR)

    prefix = merged.get(PREFIX_LEN, "").strip()
    if prefix and concerns(PREFIX_LEN, "start_addr"):
        if not _number(prefix, 1, PREFIX_MAX) or (start and not v6):
            wrong(PREFIX_LEN)                  # "Prefix length can only be used for IPv6."

    modes = tokens(merged.get(MODE))
    if concerns(MODE) and any(m not in MODES for m in modes):
        wrong(MODE)
    static = "static" in modes
    if concerns(MODE, "end_addr", "subnet_mask", "start_addr"):
        if static and end:
            wrong("end_addr")                  # "Static only accepts a starting address."
        if static and (merged.get("subnet_mask") or "").strip():
            wrong("subnet_mask")
        if not static and not end and start and not v6:
            wrong("end_addr")                  # "End address may only be left empty for static ipv4 ranges."

    ra = tokens(merged.get(RA_MODE))
    if concerns(RA_MODE) and any(m not in RA_MODES for m in ra):
        wrong(RA_MODE)
    if concerns(RA_MODE) and len(ra) > 1 and frozenset(ra) not in RA_COMBINATIONS:
        wrong(RA_MODE)                         # "Invalid RA mode combination."
    if ra and concerns(RA_MODE, "interface") and not interface:
        wrong("interface")                     # "Selecting an RA Mode requires an interface."
    if ra and prefix and concerns(RA_MODE, PREFIX_LEN) and _number(prefix, 1, PREFIX_MAX) and int(prefix) < 64:
        wrong(PREFIX_LEN)                      # "Prefix length must be at least 64 when router advertisements are used."

    priority, mtu, interval, lifetime = (merged.get(name, "").strip() for name in RA_PARAMS)
    if concerns(RA_PRIORITY) and priority and priority not in PRIORITIES:
        wrong(RA_PRIORITY)
    if concerns(RA_MTU) and mtu and not _number(mtu, *MTU_RANGE):
        wrong(RA_MTU)
    if concerns(RA_INTERVAL) and interval and not _number(interval, *INTERVAL_RANGE):
        wrong(RA_INTERVAL)
    if concerns(RA_LIFETIME) and lifetime and not _number(lifetime, 0, LIFETIME_MAX):
        wrong(RA_LIFETIME)
    # RFC 4861: a lifetime other than 0 is at least the interval; judged with the defaults the template writes for an empty value, and only while the
    # parameters are written at all (an RA mode and an interface).
    if ra and interface and concerns(RA_MODE, RA_INTERVAL, RA_LIFETIME) and (interval or lifetime):
        effective_interval = int(interval) if interval else DEFAULT_INTERVAL
        effective_lifetime = int(lifetime) if lifetime else DEFAULT_LIFETIME
        if effective_lifetime != 0 and effective_lifetime < effective_interval:
            wrong(RA_LIFETIME if lifetime else RA_INTERVAL)


# ── the span of a constructor range ──────────────────────────────────────────────────────────────────────────────────────────────


def v6_networks(net) -> dict[str, list]:
    """identifier of an interface -> the IPv6 networks of its global addresses (link-local addresses do not count: dnsmasq builds a constructor range from the
    global prefixes of the interface). An interface without any is not in the dict."""
    out: dict[str, list] = {}
    for iface in getattr(net, "interfaces", []):
        if not iface.identifier:
            continue
        for address in iface.addresses:
            try:
                value = ipaddress.ip_interface(address.address.strip())
            except ValueError:
                continue
            if value.version == 6 and not value.ip.is_link_local and not value.ip.is_loopback:
                found = out.setdefault(iface.identifier, [])
                if value.network not in found:
                    found.append(value.network)
    return out


def _partial(text: str):
    try:
        return ipaddress.IPv6Address(text.strip())
    except ValueError:
        return None


def is_constructor(side: dict) -> bool:
    return bool((side.get(CONSTRUCTOR) or "").strip()) and (side.get("start_addr") or "").strip().startswith("::")


def constructor_spans(side: dict, networks: dict[str, list] | None) -> list[tuple]:
    """The real address spans (first, last) of a constructor range: the prefix of each global address of the constructor interface plus the partial start
    and end. [] when the interface has no readable prefix or a partial address does not fit into its host bits (the span is then unknown, never "empty")."""
    first, last = _partial(side.get("start_addr") or ""), _partial(side.get("end_addr") or "") if (side.get("end_addr") or "").strip() else None
    spans = []
    for network in (networks or {}).get((side.get(CONSTRUCTOR) or "").strip(), []):
        host_bits = 128 - network.prefixlen
        if first is None or int(first) >> host_bits or (last is not None and int(last) >> host_bits):
            return []
        base = int(network.network_address)
        spans.append((ipaddress.IPv6Address(base | int(first)), ipaddress.IPv6Address(base | int(last if last is not None else first))))
    return spans


# ── the reads ────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def wants_read(action: str, fields: dict) -> bool:
    """Whether a change needs the reads of ``read``: an add or an edit that names an IPv6 field, an IPv6 start address, or (an edit) another interface. A pure IPv4
    range, or an edit of a description, costs nothing."""
    if action not in ("add", "set"):
        return False
    return any(name in fields for name in (CONSTRUCTOR, PREFIX_LEN, *RA_FIELDS)) or is_v6(fields.get("start_addr")) or (action == "set" and "interface" in fields)


@memoized
async def _kea6_on(host: OpnsenseHost) -> bool | None:
    """Whether Kea DHCPv6 is switched on (``GET kea/dhcpv6/get``, core Kea Dhcpv6Controller); None when it cannot be told."""
    try:
        general = await opnsense_client.kea_dhcpv6_settings(host)
    except OpnsenseAPIError:
        return None
    return str(general["enabled"]) == "1" if isinstance(general, dict) and "enabled" in general else None


@memoized
async def _isc6_set_up(host: OpnsenseHost) -> bool | None:
    """Whether ISC DHCPv6 is in use: the service ``dhcpd6`` of ``core/service/search`` RUNS. Being in the list is no evidence: the plugin lists the service whenever an
    interface follows a delegated prefix (``dhcpd_dhcpv6_enabled``), also with no DHCPv6 server set up (live, test A F6). The rows have no `enabled` column, so a service
    that is set up but stopped is not seen (the risk is then missing, never invented). None when the list cannot be read."""
    try:
        listing = await opnsense_client.search_services(host)
    except OpnsenseAPIError:
        return None
    rows = listing.get("rows") if isinstance(listing, dict) else None
    if not isinstance(rows, list):
        return None
    return any(isinstance(r, dict) and "dhcpd6" in (r.get("id"), r.get("name")) and str(r.get("running")) in ("1", "True", "true") for r in rows)


@memoized
async def _radvd_interfaces(host: OpnsenseHost) -> set[str] | None:
    """The identifiers of the interfaces an ENABLED radvd entry sends on (``radvd/settings/searchEntry``); None when they cannot be read."""
    try:
        answer = await opnsense_client.radvd_search_entries(host)
    except OpnsenseAPIError:
        return None
    rows = answer.get("rows") if isinstance(answer, dict) else None
    if not isinstance(rows, list):
        return None
    return {str(r.get("interface")) for r in rows if isinstance(r, dict) and str(r.get("enabled", "1")) == "1" and r.get("interface")}


@memoized
async def _dnsmasq_general(host: OpnsenseHost) -> dict:
    """The two settings of dnsmasq that the verdicts need, from ONE read: ``enable_ra`` (``dhcp.enable_ra``, True/False) and ``listen`` (the interface list ``interface``: the
    set of identifiers, EMPTY = all interfaces). A value that cannot be read is None; so is each when the whole read fails."""
    try:
        node = flatten("dnsmasq_settings", await opnsense_client.get_settings_item(host, "dnsmasq_settings", ["dhcp.enable_ra", "interface"]))
    except OpnsenseAPIError:
        return {"enable_ra": None, "listen": None}
    return {"enable_ra": node["dhcp.enable_ra"] == "1" if "dhcp.enable_ra" in node else None,
            "listen": {part.strip() for part in node["interface"].split(",") if part.strip()} if "interface" in node else None}


async def _enable_ra(host: OpnsenseHost) -> bool | None:
    return (await _dnsmasq_general(host))["enable_ra"]


async def listen_interfaces(host: OpnsenseHost) -> set[str] | None:
    """The interfaces dnsmasq listens on (``interface`` of its settings); an empty set = all; None when the list cannot be read."""
    return (await _dnsmasq_general(host))["listen"]


def wants_listen_read(action: str, fields: dict) -> bool:
    """Whether a change of a range needs the interface list: an add or an edit that names an interface (a range on "Any" has nothing to check)."""
    return action in ("add", "set") and bool((fields.get("interface") or "").strip())


@memoized
async def _dns_option_set(host: OpnsenseHost) -> bool | None:
    """Whether an own DHCP option 23 (IPv6 DNS servers) exists (``dnsmasq/settings/searchOption``, field ``option6``); None when the options cannot be read."""
    try:
        rows = await opnsense_client.search_network_objects(host, "dnsmasq_option")
    except OpnsenseAPIError:
        return None
    return any(str(r.get("option6", "")).strip() == "23" for r in rows if isinstance(r, dict))


def _track6(net) -> set[str]:
    """The interfaces whose IPv6 type is "Track Interface" (the label of ``type6`` ``track6``; UNCHECKED live: another language of the firewall gives no match,
    which means no warning, never a wrong one)."""
    return {i.identifier for i in getattr(net, "interfaces", []) if i.identifier and "track" in (i.ipv6_type or "").lower()}


async def read(host: OpnsenseHost, net) -> dict:
    """What ``assess`` needs. Keys: ``kea6`` / ``isc6`` / ``enable_ra`` / ``dns_option`` (True, False or None = could not be read), ``radvd`` (the interfaces an
    enabled radvd entry sends on, None = unreadable), ``listen`` (the interfaces dnsmasq listens on, empty = all, None = unreadable), ``track6`` and ``carp``
    (identifiers of interfaces, from the inventory)."""
    kea6, isc6, radvd, general, dns_option = await asyncio.gather(_kea6_on(host), _isc6_set_up(host), _radvd_interfaces(host), _dnsmasq_general(host), _dns_option_set(host))
    return {"kea6": kea6, "isc6": isc6, "radvd": radvd, "enable_ra": general["enable_ra"], "listen": general["listen"], "dns_option": dns_option, "track6": _track6(net),
            "carp": {v.interface for v in getattr(net, "vips", []) if (v.mode or "").lower() == "carp" and v.interface}}


# ── the verdicts ─────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _int(text: str | None) -> int | None:
    return int(text) if text and _NUMBER.fullmatch(text.strip()) else None


def assess(action: str, before: dict, after: dict, ctx: dict | None, risks: list, warnings: list, blocks: list) -> None:
    """The verdicts in the module docstring for an add or an edit of a dnsmasq range (nothing for a delete). ``before`` = the range now (empty for an add),
    ``after`` = the range as it will be, ``ctx`` = ``read`` (None or {}: nothing was read, so only what the fields alone say)."""
    if action == "del":
        return
    ctx = ctx or {}

    def changed(*names: str) -> bool:
        return action == "add" or any((after.get(n) or "") != (before.get(n) or "") for n in names)

    v6, was_v6 = is_v6(after.get("start_addr")), is_v6(before.get("start_addr")) and action != "add"
    interface = (after.get("interface") or "").strip()
    ra = tokens(after.get(RA_MODE))
    ra_before = tokens(before.get(RA_MODE))
    interval, lifetime = _int(after.get(RA_INTERVAL)), _int(after.get(RA_LIFETIME))

    # A range on an interface dnsmasq does not listen on does nothing (IPv4 and IPv6). Judged when the range is new or moves to another interface; a set that does not
    # name the interface (an edit of something else) never repeats the finding for an old range. An empty list = all interfaces, None = not readable: no verdict.
    listen = ctx.get("listen")
    if interface and listen and interface not in listen and (action == "add" or interface != (before.get("interface") or "").strip()):
        risks.append(_risk("dnsmasq_range_interface_not_listened", interface=interface[:40]))

    # An RA field where the firewall writes none, or a parameter that is written only with a mode.
    if not v6 and any((after.get(n) or "").strip() for n in RA_FIELDS) and changed(*RA_FIELDS, "start_addr"):
        warnings.append(_risk("dnsmasq_ra_fields_ignored_v4"))
    elif v6 and not ra and any((after.get(n) or "").strip() for n in RA_PARAMS) and changed(*RA_PARAMS, RA_MODE):
        warnings.append(_risk("dnsmasq_ra_params_need_mode"))
    if not v6:
        return

    # DHCPv6 next to another DHCPv6 server: only for a range that is IPv6 now and was not before (an edit of an existing range changes no socket).
    # No ``kea6`` key = nothing was read (no verdict); None = the read failed (the strict side: a risk, never a silent pass).
    if not was_v6 and "kea6" in ctx:
        if ctx["kea6"] is True:
            blocks.append(_risk("dnsmasq_v6_with_kea6"))
        if ctx.get("isc6") is True:
            risks.append(_risk("dnsmasq_v6_with_isc6"))
        if ctx["kea6"] is None or ctx.get("isc6") is None:
            risks.append(_risk("dnsmasq_v6_state_unknown"))

    # Router advertisements: effective with a mode and an interface (the template writes `ra-param` for exactly that), or with the global switch.
    def ra_active(modes: list[str], side_interface: str) -> bool:
        return bool(side_interface) and (bool(modes) or ctx.get("enable_ra") is True)

    active, was_active = ra_active(ra, interface), action != "add" and ra_active(ra_before, (before.get("interface") or "").strip())
    touched = changed(RA_MODE, "interface", "start_addr", CONSTRUCTOR)
    if active and touched and (not was_active or changed("interface")):
        radvd = ctx.get("radvd")
        if radvd is not None and interface in radvd:
            risks.append(_risk("dnsmasq_ra_with_radvd", interface=interface[:40]))
        elif radvd is None and "radvd" in ctx:
            warnings.append(_risk("dnsmasq_ra_radvd_unknown"))
        if interface in (ctx.get("track6") or ()):
            risks.append(_risk("dnsmasq_ra_with_track6", interface=interface[:40]))
        if ctx.get("dns_option") is not True:
            warnings.append(_risk("dnsmasq_ra_rdnss_firewall", interface=interface[:40]))
    if ra and interface and ctx.get("enable_ra") is False and changed(RA_MODE):
        warnings.append(_risk("dnsmasq_ra_without_enable"))
    if action == "set" and interface and v6 and changed(RA_MODE) and (ra or ra_before):
        risks.append(_risk("dnsmasq_ra_mode_change", before=",".join(ra_before)[:60] or "-", after=",".join(ra)[:60] or "-"))
    was_ra_params = action != "add" and bool(ra_before) and bool((before.get("interface") or "").strip())
    if ra and interface and lifetime == 0 and not (was_ra_params and _int(before.get(RA_LIFETIME)) == 0):
        risks.append(_risk("dnsmasq_ra_router_lifetime_zero", interface=interface[:40]))
    if ra and interface and interface in (ctx.get("carp") or ()) and changed(RA_MODE, RA_INTERVAL, RA_LIFETIME, "interface"):
        effective_interval = interval if interval is not None else DEFAULT_INTERVAL
        effective_lifetime = lifetime if (after.get(RA_LIFETIME) or "").strip() else DEFAULT_LIFETIME
        if effective_lifetime and effective_lifetime > HA_LIFETIME_FACTOR * effective_interval:
            warnings.append(_risk("dnsmasq_ra_lifetime_ha", interface=interface[:40], lifetime=effective_lifetime, interval=effective_interval))
