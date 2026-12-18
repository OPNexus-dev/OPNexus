"""The checks and the protection for the Kea subnet fields added in 1.46 K6 (plan 1.44.1 sections 1.3 and 4; the DDNS fields have their own kind, see kea_ddns_guard).

Fields (KeaDhcpv4.xml 1.0.7 of OPNsense 26.7.10, `subnets.subnet4`; ``KeaDhcpv4.php`` `getConfigSubnets`):

    interface                       InterfaceField. Binds the subnet to an interface: the subnets that name the same interface become ONE shared network
                                    (`interface_<device>` in the generated Kea configuration). The model refuses an interface that is not selected in the
                                    general settings (`KeaDhcpv4::performValidation`: "Interface is not selected in the general settings.").
    match_code / match_encoding / match_data
                                    A subnet that names a DHCP option is only for clients that send that option with that data: OPNsense makes a client
                                    class `option[<code>].hex == 0x<data>` and puts it in the subnet's `client-classes`, so every other client gets NO
                                    address from the subnet. Constraints of the model: `match_code` is required when `match_data` OR `interface` is set
                                    (DependConstraint), `match_data` is required when `match_code` is set (SetConstraint), `match_encoding` is required when
                                    `match_data` is set (DependConstraint). So an interface needs a match, and a match needs all three.
    allocator                       OptionField, blank = Kea's default: iterative, random or flq (Free Lease Queue).
    option_data.v6_only_preferred   IntegerField, minimum 300 (DHCP option 108, RFC 8925).
    option_data.v4_dnr              TextField, no line break and no quote (the model's mask `/^([^\\n"])*$/u`); a backslash is part of its syntax. The model checks
                                    NOTHING else, but Kea parses the text when it LOADS its configuration (``dnr_ok`` below), and a text it cannot read stops kea-dhcp4
                                    for every subnet (live 1.46: `1 dns.example.test 192.0.2.53` -> DHCP4_CONFIG_LOAD_FAIL). There is no IPv6 counterpart in OPNexus
                                    (the subnets of Kea DHCPv6 are not managed here).
    valid_lifetime                  IntegerField, minimum 0 and NO maximum in the model; Kea reads a lease time as a 32-bit number (the same bound as the lease times
                                    of the general settings, ``kea_settings_guard``). UNCHECKED live for the subnet field.
    option_data.static_routes       KeaStaticRoutesField: pairs "destination, router" that the model accepts as IPv4 OR IPv6 addresses (``Util::isIpAddress``); Kea's
                                    option 33 is an array of IPv4 addresses (``std_option_defs.h``), so an IPv6 address passes the model and stops Kea when it loads
                                    (``static_routes_ok``; a reservation has the same field, see ``validate_static_routes``). Derived from source, UNCHECKED live.

The verdicts:

    the interface is not one Kea serves (settings `general.interfaces`) -> block   kea_subnet_interface_not_served (the firewall refuses it: stated before)
    the subnet holds no address of the interface it is bound to          -> warning kea_subnet_interface_net_mismatch (clients get an address of a network
                                                                              that the interface is not in)
    other subnets use the same interface                                 -> warning kea_subnet_shared_network (they become one shared network)
    a match is set or changed                                            -> risk    kea_subnet_match_restricts (every client that does not send the option
                                                                              with that data stops getting an address from this subnet)
    option 108 is set or changed                                         -> risk    kea_v6_only_preferred (supporting clients switch DHCPv4 off for that many
                                                                              seconds; without working IPv6-only access they lose their IPv4)
    the allocator becomes flq                                            -> warning kea_allocator_flq (a list of the free addresses is kept in memory)
    a subnet that has DDNS fields is deleted                             -> risk    kea_subnet_del_ddns_lost (1.46 V2a, F-5: the DDNS fields are outside the
                                                                              whitelist, so taking the delete back brings the subnet back WITHOUT zone, DNS server and key)

UNCHECKED live (list "to check" of 1.46 K6): that the firewall really refuses an interface without a match, the effect of the shared network on a lab
network, option 108 on a client that supports it, flq on a real pool.
"""
from __future__ import annotations

import ipaddress
import re

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import kea_settings_guard, opnsense_client
from app.services.network_kinds_core import flatten
from app.services.network_kinds_core import network as _network
from app.services.network_kinds_core import risk as _risk
from app.services.opnsense_client import OpnsenseAPIError

INTERFACE = "interface"
MATCH_CODE, MATCH_ENCODING, MATCH_DATA = "match_code", "match_encoding", "match_data"
MATCH = (MATCH_CODE, MATCH_ENCODING, MATCH_DATA)
ALLOCATOR = "allocator"
V6_ONLY, V4_DNR = "option_data.v6_only_preferred", "option_data.v4_dnr"
FIELDS = {INTERFACE, *MATCH, ALLOCATOR, V6_ONLY, V4_DNR}
ALLOCATORS = ("iterative", "random", "flq")
V6_ONLY_MIN = 300
VALID_LIFETIME, STATIC_ROUTES = "valid_lifetime", "option_data.static_routes"
MAX_SECONDS = kea_settings_guard.MAX_SECONDS
SHOWN = 5

# ── the DNR option (162): what Kea reads when it loads its configuration ─────────────────────────────────────────────────────────
# Kea (isc-projects/kea, ``src/lib/dhcp/option4_dnr.cc``, ``Option4Dnr::parseConfigData`` and ``DnrInstance::parseDnrInstanceConfigData``; ``src/lib/util/str.cc``
# ``tokens``): the text is a list of DNR instances separated by "|"; one instance is "priority, ADN[, addresses[, SvcParams]]" separated by ",". A backslash escapes the
# separator (`\,` and `\|`; written `\\,` in a JSON example). Priority = an unsigned 16-bit number. ADN = a domain name (``isc::dns::Name``; a final dot is optional). Addresses = IPv4 addresses
# separated by blanks, at least one when the field is there. SvcParams = "key=value" pairs separated by blanks; only `alpn`, `port` and `dohpath` are accepted (each once),
# `ipv4hint` and `ipv6hint` are forbidden, an alpn id must be one of the IANA list, `port` is a 16-bit number, `dohpath` must hold "{?dns}" and is REQUIRED when an alpn id
# starts with "h" (an HTTP id). Read from the master branch of Kea: the SvcParams rules (the key list, the alpn ids) may differ a little in the Kea version of a firewall, so a
# rare SvcParams value can be judged wrongly either way; the first three fields (priority, name, addresses) are the part that the live failure of 1.46 showed. Empty fields
# are dropped by Kea's own splitting, and so they are here.
_ALPN_IDS = frozenset({
    "http/0.9", "http/1.0", "http/1.1", "spdy/1", "spdy/2", "spdy/3", "stun.turn", "stun.nat-discovery", "h2", "h2c", "webrtc", "c-webrtc", "ftp", "imap", "pop3",
    "managesieve", "coap", "xmpp-client", "xmpp-server", "acme-tls/1", "mqtt", "dot", "ntske/1", "sunrpc", "h3", "smb", "irc", "nntp", "nnsp", "doq", "sip/2", "tds/8.0",
    "dicom"})
_SVC_KEYS = frozenset({"alpn", "port", "dohpath"})
_ADN_LABEL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
_UINT16 = re.compile(r"[0-9]{1,5}")
EXAMPLE_DNR = "100, dns.example.test., 192.0.2.53"


def _tokens(text: str, delimiters: str, escape: bool = False) -> list[str]:
    """Kea's own splitting (``isc::util::str::tokens``): empty tokens are dropped; with ``escape`` a backslash keeps the next delimiter (or backslash) inside the token."""
    result: list[str] = []
    token: list[str] = []
    in_token = escaped = False
    for char in text:
        if char in delimiters:
            if not in_token:
                continue
            if escaped:
                escaped = False
                token.append(char)
                continue
            if token:
                result.append("".join(token))
            in_token, token = False, []
        elif escape and char == "\\":
            in_token = True
            if escaped:
                escaped = False
                token.append(char)
            else:
                escaped = True
        else:
            in_token = True
            if escaped:
                escaped = False
                token.append("\\")
            token.append(char)
    if escaped:
        token.append("\\")
    if token:
        result.append("".join(token))
    return result


def _uint16(text: str) -> bool:
    return _UINT16.fullmatch(text) is not None and int(text) <= 65535


def _ipv4(text: str) -> bool:
    text = text.strip()
    try:
        return text.isascii() and ipaddress.IPv4Address(text) is not None
    except ValueError:
        return False


def _adn_ok(name: str) -> bool:
    """A domain name Kea reads as the authentication domain name: labels of letters, digits, "_" and "-" (at most 63 each), at most 253 characters, a final dot allowed."""
    name = name[:-1] if name.endswith(".") else name
    return 0 < len(name) <= 253 and all(_ADN_LABEL.fullmatch(label) for label in name.split("."))


def _svc_params_ok(text: str) -> bool:
    seen: set[str] = set()
    http = False
    for pair in _tokens(text.strip(), " "):
        parts = _tokens(pair.strip(), "=")
        if len(parts) != 2:
            return False
        key, value = parts[0].strip(), parts[1].strip()
        if key not in _SVC_KEYS or key in seen or not value:
            return False
        seen.add(key)
        if key == "alpn":
            ids = _tokens(value, ",")
            if not ids or any(i not in _ALPN_IDS for i in ids):
                return False
            http = http or any(i[0] == "h" for i in ids)
        elif key == "port" and not _uint16(value):
            return False
        elif key == "dohpath" and "{?dns}" not in value:
            return False
    return not http or "dohpath" in seen


def _dnr_instance_ok(text: str) -> bool:
    fields = _tokens(text, ",", escape=True)
    if not 2 <= len(fields) <= 4:
        return False
    if not _uint16(fields[0].strip()) or not _adn_ok(fields[1].strip()):
        return False
    if len(fields) > 2:
        addresses = _tokens(fields[2].strip(), " ")
        if not addresses:
            return False
        if not all(_ipv4(address) for address in addresses):
            return False
    return len(fields) < 4 or _svc_params_ok(fields[3])


def dnr_ok(text: str) -> bool:
    """Whether Kea can read ``text`` as the data of the option `v4-dnr` (see above); a quote or a line break is what the model itself refuses."""
    if '"' in text or "\n" in text:
        return False
    instances = _tokens(text, "|", escape=True)
    return bool(instances) and all(_dnr_instance_ok(i) for i in instances)


def static_routes_ok(text: str) -> bool:
    """Kea's option 33 (`static-routes`) is an array of IPv4 addresses (``std_option_defs.h``), the model's field also takes IPv6 addresses: every entry must be IPv4,
    in pairs (destination, router) as the model demands."""
    entries = [part.strip() for part in text.split(",")]
    if len(entries) % 2:
        return False
    return all(_ipv4(entry) for entry in entries)


def validate_static_routes(merged: dict, touched: set[str] | None) -> None:
    """422 for a static route Kea cannot load (also used for a reservation, which has the same field)."""
    if (touched is None or STATIC_ROUTES in touched) and merged.get(STATIC_ROUTES, "").strip() and not static_routes_ok(merged[STATIC_ROUTES]):
        raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=STATIC_ROUTES)


def validate(merged: dict, net, touched: set[str] | None) -> None:
    """What the firewall would refuse with a bare 502, as a 422 with the field name. ``merged`` = the subnet as it will be, ``touched`` = the fields the
    change sends (None = an add: everything is judged). No verdict on the interface when the interfaces of the firewall could not be read."""
    def concerns(*names: str) -> bool:
        return touched is None or bool(touched.intersection(names))

    def wrong(name: str) -> None:
        raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=name)

    allocator = merged.get(ALLOCATOR, "")
    if concerns(ALLOCATOR) and allocator and allocator not in ALLOCATORS:
        wrong(ALLOCATOR)
    seconds = merged.get(V6_ONLY, "")
    if concerns(V6_ONLY) and seconds and not (seconds.isascii() and seconds.isdecimal() and V6_ONLY_MIN <= int(seconds) <= MAX_SECONDS):
        wrong(V6_ONLY)
    dnr = merged.get(V4_DNR, "")
    if concerns(V4_DNR) and dnr and not dnr_ok(dnr):
        raise api_error(422, ErrorCode.KEA_DNR_INVALID, field=V4_DNR, example=EXAMPLE_DNR)
    lifetime = merged.get(VALID_LIFETIME, "").strip()
    if concerns(VALID_LIFETIME) and lifetime and not (lifetime.isascii() and lifetime.isdecimal() and int(lifetime) <= MAX_SECONDS):
        wrong(VALID_LIFETIME)
    validate_static_routes(merged, touched)
    interface = merged.get(INTERFACE, "")
    known = {i.identifier for i in net.interfaces if i.identifier}
    if concerns(INTERFACE) and interface and known and interface not in known:
        wrong(INTERFACE)
    # The constraints of the model between the four fields (see the module docstring). The field that is missing is the one named.
    if concerns(INTERFACE, *MATCH):
        code, encoding, data = (merged.get(name, "").strip() for name in MATCH)
        if (data or interface) and not code:
            wrong(MATCH_CODE)
        if code and not data:
            wrong(MATCH_DATA)
        if data and not encoding:
            wrong(MATCH_ENCODING)


def _ids(text: str) -> set[str]:
    return kea_settings_guard._ids(text)


async def read(host: OpnsenseHost, uuid: str | None, fields: dict, net) -> dict:
    """What ``assess`` needs for a change that names an interface: ``served`` (the interfaces of the general settings, None = not readable) and
    ``networks`` (the networks of the interface's addresses, from the inventory)."""
    interface = fields.get(INTERFACE, "")
    if not interface:
        return {}
    try:
        node = flatten("kea_settings", await opnsense_client.get_settings_item(host, "kea_settings", [kea_settings_guard.INTERFACES]))
        served = _ids(node.get(kea_settings_guard.INTERFACES, "")) if kea_settings_guard.INTERFACES in node else None
    except OpnsenseAPIError:
        served = None
    networks: list[str] | None = None
    for iface in net.interfaces:
        if iface.identifier == interface:
            networks = []
            for address in iface.addresses:
                try:
                    networks.append(str(ipaddress.ip_interface(address.address.strip()).network))
                except ValueError:
                    continue
    others = sum(1 for s in net.kea_subnets if s.interface == interface and s.uuid != uuid)
    return {"served": served, "networks": networks, "shared_with": others}


# The DDNS fields of a subnet (KeaDhcpv4.xml 26.7.10) that count as "set" when the firewall holds a value other than empty or "0": a delete of a subnet loses them.
DDNS_FIELDS = ("ddns_forward_zone", "ddns_reverse_zone", "ddns_qualifying_suffix", "ddns_dns_server", "ddns_dns_port", "ddns_domain_key_name", "ddns_domain_key_secret",
               "ddns_domain_key_algorithm", "ddns_override_no_update", "ddns_override_client_update", "ddns_update_on_renew", "ddns_conflict_resolution_mode")


async def read_delete(host: OpnsenseHost, uuid: str | None) -> dict:
    """What ``assess`` needs for a delete: how many DDNS fields the subnet holds (``ddns``; None when the subnet cannot be read: no verdict). Only the NUMBER leaves this
    function: the node carries the TSIG secret in the clear, and it is looked at for "not empty" and dropped."""
    if not uuid:
        return {}
    try:
        node = flatten("kea_subnet", await opnsense_client.get_network_item(host, "kea_subnet", uuid))
    except OpnsenseAPIError:
        return {"ddns": None}
    return {"ddns": sum(1 for name in DDNS_FIELDS if node.get(name, "") not in ("", "0"))}


def assess(action: str, before: dict, after: dict, ctx: dict | None, risks: list, warnings: list, blocks: list) -> None:
    """The verdicts in the module docstring for an add, an edit or a delete of a subnet; ``before``/``after`` hold the sent fields' values, ``ctx`` is ``read`` (an edit that names
    an interface) or ``read_delete`` (a delete)."""
    ctx = ctx or {}
    if action == "del":
        if ctx.get("ddns"):
            risks.append(_risk("kea_subnet_del_ddns_lost", count=ctx["ddns"]))
        return
    interface = after.get(INTERFACE, "")
    if interface and interface != before.get(INTERFACE, ""):
        if ctx.get("served") is not None and interface not in ctx["served"]:
            blocks.append(_risk("kea_subnet_interface_not_served", interface=interface[:40]))
        subnet = _network(after.get("subnet", "")) if after.get("subnet") else None
        networks = ctx.get("networks")
        if subnet is not None and networks:
            inside = False
            for text in networks:
                inner = _network(text)
                if inner is not None and inner.version == subnet.version and (inner.subnet_of(subnet) or subnet.subnet_of(inner)):
                    inside = True
            if not inside:
                warnings.append(_risk("kea_subnet_interface_net_mismatch", interface=interface[:40]))
        if ctx.get("shared_with"):
            warnings.append(_risk("kea_subnet_shared_network", interface=interface[:40], count=ctx["shared_with"]))
    if any(after.get(name, "") != before.get(name, "") for name in MATCH) and after.get(MATCH_CODE, ""):
        risks.append(_risk("kea_subnet_match_restricts", option=after[MATCH_CODE][:20]))
    if after.get(V6_ONLY, "") and after[V6_ONLY] != before.get(V6_ONLY, ""):
        risks.append(_risk("kea_v6_only_preferred", seconds=after[V6_ONLY][:12]))
    if after.get(ALLOCATOR, "") == "flq" and before.get(ALLOCATOR, "") != "flq":
        warnings.append(_risk("kea_allocator_flq"))
