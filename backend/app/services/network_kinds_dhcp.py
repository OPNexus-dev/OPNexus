"""The DHCP kinds of the network change flow: dnsmasq hosts and ranges, Kea subnets and reservations (1.44 Phase 2, P2-00).

Data (``FIELDS``, ``OBJECT_COLUMNS``, ``SECTION``, ``DHCP_KINDS``, ``DHCP_SYNC_ITEMS``), the validation of Kea objects (``validate_kea``), the lock-out
guard (``_assess_dhcp_lockout`` and the reads behind it), the check of what a change of these kinds risks (``assess_dhcp``) and the reads
that check needs (``dhcp_context``). Moved out of ``network_change_service`` without a change of behaviour; the flow merges the tables and
calls the two hooks. Later packages add kinds and checks HERE, not in the flow.
"""
import asyncio
import ipaddress
import re
import time
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import dhcp_leases, dhcp_option_checks, dhcp_option_refs, dhcp_service, ha_sync_service, kea_ha_guard, kea_ha_service, kea_settings_guard, network_service, opnsense_client
from app.services.network_kinds_core import flatten, memoized
from app.services.network_kinds_core import ip as _ip
from app.services.network_kinds_core import network as _network
from app.services.network_kinds_core import risk as _risk
from app.services.opnsense_client import OpnsenseAPIError

# DHCP data: applying any of it restarts the DHCP service of the firewall (and, with dnsmasq, reloads DNS and the packet filter as well).
# The value is the service that restarts. The warning is a notice, never a reason for an acknowledgement (plan 1.44 WP-07, DHCP design S4).
DHCP_KINDS = {"dhcp_host": "dnsmasq", "dhcp_range": "dnsmasq", "kea_subnet": "kea", "kea_reservation": "kea",
              # P2-14: own options and network boot. Registering them here is what brings the HA block of Kea (receiver) and the restart notes.
              "kea_option": "kea", "dnsmasq_option": "dnsmasq", "dnsmasq_boot": "dnsmasq", "dnsmasq_tag": "dnsmasq",
              # P2-15: the general settings of Kea (a settings object, see network_kinds_core.SINGLETON_KINDS); the HA block and the restart notice follow from here.
              "kea_settings": "kea",
              # 1.45 K1: the HA peers of Kea (a table: name, role, url). The sync block of a receiver and the restart notice follow from here.
              "kea_peer": "kea"}
# The HA config-sync item (id in `syncitems` of core/hasync/get) that carries each DHCP service; both ids are in the fixtures.
DHCP_SYNC_ITEMS = {"dnsmasq": ha_sync_service.DNSMASQ, "kea": ha_sync_service.KEA}

# Only these fields can be sent; anything else is rejected, never forwarded.
FIELDS: dict[str, set[str]] = {
    "dhcp_host": {"host", "domain", "local", "ip", "hwaddr", "client_id", "lease_time", "ignore", "descr"},
    "kea_subnet": {"subnet", "pools", "valid_lifetime", "next_server", "description", "option_data.routers",
                   "option_data.domain_name_servers", "option_data.domain_name", "option_data.ntp_servers",
                   "option_data_autocollect",
                   # P2-14 (field names of KeaDhcpv4.xml 26.7.10, read from the source; UNCHECKED live until L-B2: `match-client-id`, `ping_check`).
                   # Not the DDNS fields (`ddns_*`, one of them is a secret): they stay unwritable.
                   "option_data.domain_search", "option_data.time_servers", "option_data.tftp_server_name", "option_data.boot_file_name",
                   "option_data.classless_static_route", "option_data.static_routes", "match-client-id", "ping_check", "option"},
    "kea_reservation": {"subnet", "ip_address", "hw_address", "client_id", "hostname", "description", "next_server",
                        # P2-14: the option block of a reservation is the subnet's without `v6_only_preferred` and `v4_dnr`.
                        "option_data.routers", "option_data.domain_name_servers", "option_data.domain_name", "option_data.ntp_servers",
                        "option_data.domain_search", "option_data.time_servers", "option_data.tftp_server_name", "option_data.boot_file_name",
                        "option_data.classless_static_route", "option_data.static_routes", "option"},
    # P2-14: own options (Kea options.option, dnsmasq dhcp_options.option), network boot (dhcp_boot.boot) and tags (dhcp_tags.tag).
    "kea_option": {"code", "encoding", "data", "force", "match_code", "match_encoding", "match_data", "description"},
    "dnsmasq_option": {"type", "option", "option6", "interface", "tag", "set_tag", "value", "force", "description"},
    "dnsmasq_boot": {"interface", "tag", "filename", "servername", "address", "description"},
    "dnsmasq_tag": {"tag"},
    "dhcp_range": {"interface", "start_addr", "end_addr", "subnet_mask", "lease_time", "domain_type", "domain", "description"},
    # Settings object (P2-05, see network_kinds_core.SINGLETON_KINDS), P2-15: four paths, nothing else. NOT `general.manual_config` (read to refuse, never
    # written), `dhcp_socket_type`, `compatibility`, `lexpire.*`, `ha.*`: a wrong value there stops Kea or breaks its HA.
    "kea_settings": set(kea_settings_guard.WHITELIST),
    # 1.45 K1: `ha_peers.peer` of KeaDhcpv4.xml (26.7.10): name, role (primary | standby), url. The peers of the pair are the same two on both nodes.
    "kea_peer": {"name", "role", "url"},
}
SECRET_FIELDS: dict[str, set[str]] = {}
# Section of HostNetwork that must be readable for the kind to be managed on this firewall.
SECTION = {"dhcp_host": "dhcp_hosts", "kea_subnet": "kea_subnets", "kea_reservation": "kea_reservations"}
# Columns the generic object lists show (the firewall's own field names). Lists never carry fields outside FIELDS.
OBJECT_COLUMNS: dict[str, list[str]] = {
    "dhcp_range": ["interface", "start_addr", "end_addr", "subnet_mask", "lease_time", "description"],
    "kea_option": ["code", "encoding", "data", "force", "description"],
    "kea_peer": ["name", "role", "url"],
    "dnsmasq_option": ["type", "option", "interface", "tag", "set_tag", "value", "description"],
    "dnsmasq_boot": ["interface", "tag", "filename", "servername", "address", "description"],
    "dnsmasq_tag": ["tag"],
}
# Columns that hold an id of another object (a tag, an interface): the generic list shows the firewall's own label (`%<column>` of the row) for them.
LABEL_COLUMNS: dict[str, set[str]] = {"dnsmasq_option": {"interface", "tag", "set_tag"}, "dnsmasq_boot": {"interface", "tag"}}

# The fields that hold the id(s) of own options or tags: the review table names them (the id stays as a tooltip), see ``change_labels``.
REFERENCE_FIELDS: dict[str, tuple[str, ...]] = {"kea_subnet": ("option",), "kea_reservation": ("option",), "dnsmasq_option": ("tag", "set_tag"),
                                                "dnsmasq_boot": ("tag",)}
# What must be given (an add) or must not be emptied (an edit): the firewall's model says "required" for these (plan P2-14; the description of a
# Kea option is also its key: it must be unique).
REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {"kea_option": ("code", "description"), "dnsmasq_boot": ("filename",), "dnsmasq_tag": ("tag",),
                                               "kea_peer": ("name", "role", "url")}
# The fields that are unique among the objects of the kind, each on its own (the firewall refuses a second one with a bare error: the preview says it first).
# A peer needs its name AND its url to be unique (UniqueConstraint on both in the model).
UNIQUE_FIELDS: dict[str, tuple[str, ...]] = {"kea_option": ("description",), "dnsmasq_tag": ("tag",), "kea_peer": ("name", "url")}
# Text that ends up inside a quoted string of the generated Kea configuration: a quote or backslash would break the JSON and Kea would not start.
# The model says "no quote" for the option block; the stricter rule (also backslash, also the option data) costs no real value. UNCHECKED: the model's
# own pattern; this is the safe side.
KEA_TEXT_FIELDS: dict[str, set[str]] = {
    "kea_subnet": {"option_data.domain_search", "option_data.tftp_server_name", "option_data.boot_file_name", "option_data.domain_name"},
    "kea_reservation": {"option_data.domain_search", "option_data.tftp_server_name", "option_data.boot_file_name", "option_data.domain_name"},
    "kea_option": {"data", "match_data"},
    "kea_peer": {"name", "url"},
}
# The fields of network boot: changing one takes effect at the next boot or lease renewal of every client of the network.
PXE_FIELDS = ("option_data.tftp_server_name", "option_data.boot_file_name", "next_server")

# With "collect options automatically" (option_data_autocollect = 1) the firewall overwrites these four values with its own when it
# saves a Kea subnet (KeaDhcpv4.php setNodes, DHCP design L7/S2): a value sent along with it is lost, and the read-back would
# report a mismatch without saying why.
# What "collect options automatically" overwrites: KeaDhcpv4::setNodes (26.7.10, read on test-fw-3 in the 1.44 live test) sets routers, DNS servers
# and NTP servers of every collecting subnet that matches an interface address to that address, each time the Kea SETTINGS are saved
# (dhcpv4/set); add/set of a subnet itself keep the posted values until then. The domain name is not touched (an empty one becomes the system
# domain in the generated config, an explicit one stays), so it is not blocked.
KEA_AUTOCOLLECT_FIELDS = ("option_data.routers", "option_data.domain_name_servers", "option_data.ntp_servers")


def _kea_pool_inside(pool: str, network) -> bool | None:
    """Whether the pool ("a-b" or a CIDR) lies completely inside ``network``; None when the text is no pool we can read (the
    firewall's own validation then speaks). The last address of the network (broadcast) still counts as inside."""
    pool = pool.strip()
    try:
        if "-" in pool:
            first, last = (ipaddress.ip_address(part.strip()) for part in pool.split("-", 1))
            if first.version != network.version or last.version != network.version:
                return False
            return int(network.network_address) <= int(first) and int(last) <= int(network.broadcast_address)
        inner = ipaddress.ip_network(pool, strict=False)
    except ValueError:
        return None
    if inner.version != network.version:
        return False
    return int(network.network_address) <= int(inner.network_address) and int(inner.broadcast_address) <= int(network.broadcast_address)


def normalize(kind: str, values: dict) -> dict:
    """The values of a kind in one form for comparing and sending (a list that is really a set is sorted); the same dict for every other kind."""
    return kea_settings_guard.normalize(values) if kind == "kea_settings" else values


def validate_kea(kind: str, action: str, merged: dict, net, touched: set[str] | None = None) -> None:
    """What Kea would silently ignore or the firewall refuse with a bare 502, as a 422 with the field names (plan 1.44 WP-05; DHCP
    design S1 and S6). ``merged`` is the object as it will be (existing values plus the change). A delete is never checked.
    ``touched`` (an edit: the fields that are sent) limits a rule to the fields it is about, so an unrelated edit - a description - of
    an object that was already wrong is not blocked for it; None (an add) checks everything.
      kea_reservation: exactly one of hw_address / client_id (KEA_MAC_OR_CLIENT_ID); an address (KEA_IP_REQUIRED); ip_address inside the subnet (KEA_IP_OUTSIDE_SUBNET);
      kea_subnet: every pool completely inside the subnet (KEA_POOL_OUTSIDE_SUBNET).
    A subnet that is not known or not readable, an address or pool that is no address or pool: no verdict (the firewall decides)."""
    if action == "del" or kind not in ("kea_reservation", "kea_subnet", "kea_settings"):
        return

    def concerns(*fields: str) -> bool:
        return touched is None or bool(touched.intersection(fields))

    if kind == "kea_settings":
        kea_settings_guard.validate(merged, net, touched)
        return
    if kind == "kea_reservation":
        if concerns("hw_address", "client_id") and bool(merged.get("hw_address")) == bool(merged.get("client_id")):
            raise api_error(422, ErrorCode.KEA_MAC_OR_CLIENT_ID)
        if concerns("ip_address") and not (merged.get("ip_address") or "").strip():
            raise api_error(422, ErrorCode.KEA_IP_REQUIRED)      # live 1.44 (LBC-4): OPNsense 26.7.10 refuses a Kea reservation without an address
        known = next((s for s in net.kea_subnets if s.uuid == merged.get("subnet")), None)
        subnet = _network(known.subnet) if known else None
        ip = _ip(merged.get("ip_address", "")) if merged.get("ip_address") else None
        if concerns("ip_address", "subnet") and subnet is not None and ip is not None and (ip.version != subnet.version or ip not in subnet):
            raise api_error(422, ErrorCode.KEA_IP_OUTSIDE_SUBNET, ip=str(ip), subnet=known.subnet)
    else:
        subnet = _network(merged.get("subnet", "")) if merged.get("subnet") else None
        if concerns("pools", "subnet") and subnet is not None:
            for pool in re.split(r"[,\r\n]+", merged.get("pools", "")):
                if pool.strip() and _kea_pool_inside(pool, subnet) is False:
                    raise api_error(422, ErrorCode.KEA_POOL_OUTSIDE_SUBNET, pool=pool.strip()[:80], subnet=merged["subnet"])


_INTEGER_RANGES = {"int8": (-128, 127), "int16": (-32768, 32767), "int32": (-2147483648, 2147483647),
                   "uint8": (0, 255), "uint16": (0, 65535), "uint32": (0, 4294967295)}
_DECIMAL = re.compile(r"-?[0-9]{1,12}")                 # ASCII digits only (\d would take every Unicode digit)
_HEX_BYTES = re.compile(r"(?:[0-9a-fA-F]{2})+")           # byte pairs: no `0x`, no `:` (OPNsense 26.7.10, live 1.44 LBC-2)
_FQDN_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
# A DHCP option holds at most 255 bytes.
OPTION_BYTES = 255
# The encodings OPNsense 26.7.10 accepts for a Kea option code (KeaOptionDataField, live 1.44 LBC-2: "Encoding 'string' is not valid for option 6, use
# ipv4-address or hex"): the type Kea defines for the standard option, or `hex`. A code in the private range 224-254 (Kea defines no option for them, e.g.
# 252) takes `hex` only ("use hex instead"). A code of Kea's table that is not listed here, and every other code, gets no verdict (the firewall decides).
# The type of a standard option is Kea's own (std_option_defs); the list holds only the options whose type is certain and a single value.
_NATIVE_BY_CODE: dict[str, tuple[int, ...]] = {
    "ipv4-address": (1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 28, 32, 41, 42, 44, 45, 48, 49, 50, 54, 65, 68, 69, 70, 71, 72, 73, 74, 75, 76, 85, 89, 92, 118),
    "string": (12, 14, 17, 18, 40, 47, 56, 62, 64, 66, 67, 86, 87, 98, 100, 101, 114),
    "fqdn": (15,), "boolean": (19, 20, 27, 29, 30, 31, 34, 36, 39), "uint8": (23, 37, 46, 52, 53), "uint16": (13, 22, 26, 57),
    "uint32": (24, 35, 38, 51, 58, 59, 91, 108), "int32": (2,),
}
_ENCODINGS_BY_CODE: dict[int, frozenset[str]] = {code: frozenset({native, "hex"}) for native, codes in _NATIVE_BY_CODE.items() for code in codes}
_ENCODINGS_BY_CODE[60] = frozenset({"hex", "string"})       # vendor-class-identifier is binary: Kea reads it as hex or as text
PRIVATE_CODES = range(224, 255)      # IANA "reserved (private use)": Kea has no option for them, the firewall takes hex only (live: 252)
# Words of dnsmasq's configuration line (`tag:<name>,<option>,<value>`, `dhcp-boot=tag:<tag>,<file>,<server>`): a comma or a blank in a tag name, the
# tag that an option sets, a boot file name or a server name would split the word in two (P2-14, L4). An option value is not judged here: a list of
# servers is one value with commas, a text value may hold blanks, and a line break is refused for every field by the flow.
DNSMASQ_WORD_BAD = re.compile(r"[,\s]")
DNSMASQ_WORD_FIELDS: dict[str, tuple[tuple[str, re.Pattern], ...]] = {
    "dnsmasq_tag": (("tag", DNSMASQ_WORD_BAD),),
    "dnsmasq_boot": (("filename", DNSMASQ_WORD_BAD), ("servername", DNSMASQ_WORD_BAD)),
    "dnsmasq_option": (("set_tag", DNSMASQ_WORD_BAD),),
}
# The two groups of an own Kea option whose data must fit its encoding (and the encoding its code): (data field, encoding field, code field).
OPTION_DATA_PAIRS = (("data", "encoding", "code"), ("match_data", "match_encoding", "match_code"))


def _fqdn_ok(name: str) -> bool:
    """One host name, no trailing dot (the firewall refuses "a.example." as "Invalid FQDN")."""
    return 0 < len(name) <= 253 and all(_FQDN_LABEL.fullmatch(label) for label in name.split("."))


def _encoding_allowed(code: str, encoding: str) -> bool:
    """Whether OPNsense takes ``encoding`` for the option ``code`` (see ``_ENCODINGS_BY_CODE``). No verdict (True) for a code that is not a number or not known."""
    code = code.strip()
    if not (code.isascii() and code.isdecimal()):
        return True
    number = int(code)
    if number in _ENCODINGS_BY_CODE:
        return encoding in _ENCODINGS_BY_CODE[number]
    if number in PRIVATE_CODES:
        return encoding == "hex"
    return True


def _option_data_fits(encoding: str, data: str) -> bool:
    """Whether ``data`` is a value of the Kea option ``encoding``, by the rules of OPNsense 26.7.10 (KeaOptionDataField, live 1.44 LBC-2, probed with
    ``add_option``): hex = byte pairs without ``0x`` and ``:``; integers decimal only and inside the width; one address per entry of a list; ``boolean`` true,
    false, 0 or 1 in any case; ``fqdn`` ONE name without a trailing dot; a string without ``'`` or ``"``. An encoding that is not one of these: no verdict
    (the firewall's own select decides)."""
    text = data.strip()
    if encoding == "string":
        return len(data.encode("utf-8")) <= OPTION_BYTES and "'" not in data and '"' not in data
    if not text.isascii():
        return False
    if encoding in _INTEGER_RANGES:
        low, high = _INTEGER_RANGES[encoding]
        return _DECIMAL.fullmatch(text) is not None and low <= int(text) <= high
    if encoding in ("ipv4-address", "ipv6-address"):
        version = 4 if encoding == "ipv4-address" else 6
        for part in (part.strip() for part in text.split(",")):
            try:
                address = ipaddress.ip_address(part) if part and "%" not in part and "/" not in part else None
            except ValueError:
                address = None
            if address is None or address.version != version:
                return False
        return True
    if encoding == "boolean":
        return text.lower() in ("true", "false", "0", "1")
    if encoding == "hex":
        return _HEX_BYTES.fullmatch(text) is not None
    if encoding == "fqdn":
        return _fqdn_ok(text)
    return True


# The host name fields the firewall judges with its HostnameField (live 1.44 LD-7: "opnexus..test" and "opnexus test" were refused after the preview said
# `can_execute`). Only what is certain is refused here: a blank inside the name, an empty label (two dots in a row, a dot at the start).
HOSTNAME_FIELDS = {"kea_reservation": ("hostname",), "dhcp_host": ("host",)}
_HOSTNAME_BAD = re.compile(r"\s|\.\.|^\.")
# `next_server` of a Kea subnet or reservation is the IPv4 address of the boot server (DHCP "siaddr"): live 1.44 LE-4 - `198.18.30.999` passed the preview and the
# firewall refused it (a 502, in a batch a roll back). An empty value is no value. Four ASCII numbers up to 255; leading zeros are left to the firewall.
IPV4_FIELDS = {"kea_subnet": ("next_server",), "kea_reservation": ("next_server",)}
_IPV4_TEXT = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}")


def _ipv4_text(value: str) -> bool:
    text = value.strip()
    return _IPV4_TEXT.fullmatch(text) is not None and all(int(part) <= 255 for part in text.split("."))


def check_fields(kind: str, fields: dict[str, str]) -> None:
    """The text a Kea field may not carry (a quote or backslash would break the generated JSON: Kea would not start), and the words of dnsmasq that may
    not hold a comma or a blank, and the host names of a Kea reservation and a dnsmasq host (no blank, no empty label, LD-7) and the IPv4 address `next_server` (LE-4): a 422 with the field name (P2-14). A newline or control character is already refused for every kind by the flow.
    The data of an own Kea option is judged against its encoding by ``check_option_data`` (on the object as it will be, not on what is sent)."""
    for name in KEA_TEXT_FIELDS.get(kind, ()):
        if '"' in fields.get(name, "") or "\\" in fields.get(name, ""):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=name)
    for name, bad in DNSMASQ_WORD_FIELDS.get(kind, ()):
        if bad.search(fields.get(name, "")):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=name)
    for name in HOSTNAME_FIELDS.get(kind, ()):
        if _HOSTNAME_BAD.search(fields.get(name, "")):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=name)
    for name in IPV4_FIELDS.get(kind, ()):
        if fields.get(name, "").strip() and not _ipv4_text(fields[name]):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=name)
    if kind == "kea_peer":
        check_peer(fields)


PEER_ROLES = kea_ha_guard.ROLES


def check_peer(fields: dict[str, str]) -> None:
    """A Kea HA peer (1.45 K1): the role is one of the two the firewall knows; the URL is an http or https URL with a host and, when it names a port, a
    port that fits (the model's UrlField takes more, Kea's HA needs exactly this; no user info: it would end up in the generated configuration and in the
    peer list of the other node). The name is judged by the quote rule of ``KEA_TEXT_FIELDS`` and by being required. An empty value is left to
    ``check_required`` (an edit that does not send the field never gets here)."""
    role = fields.get("role", "")
    if "role" in fields and role and role not in PEER_ROLES:
        raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field="role")
    url = fields.get("url", "")
    if "url" in fields and url:
        host, _port = kea_ha_service.split_url(url)
        lowered = url.lower()
        if not (lowered.startswith("http://") or lowered.startswith("https://")) or not host or "@" in url or any(c.isspace() for c in url):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field="url")
        try:
            urlsplit(url).port       # a port that is no number or not 0-65535 raises here
        except ValueError:
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field="url") from None


def check_option_data(kind: str, action: str, merged: dict[str, str], touched: set[str] | None = None) -> None:
    """The data of an own Kea option must fit its encoding, judged on the object AS IT WILL BE (an edit: what it holds plus the change; an add: the
    form plus the firewall's default encoding when none is sent), so an edit of the data alone or of the encoding alone is checked too. ``touched``
    (an edit: the fields that are sent) keeps an unrelated edit of an object that was already wrong from being blocked; None (an add) checks both pairs.
    No encoding or no data: no verdict."""
    if kind != "kea_option" or action == "del":
        return
    for data, encoding, code in OPTION_DATA_PAIRS:
        if touched is not None and not touched.intersection((data, encoding, code)):
            continue
        if not (merged.get(data, "").strip() and merged.get(encoding)):
            continue
        if not _encoding_allowed(merged.get(code, ""), merged[encoding]):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=encoding)      # live 1.44 (LBC-2): the firewall refuses this encoding for this code
        if not _option_data_fits(merged[encoding], merged[data]):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=data)


async def option_defaults(host: OpnsenseHost, kind: str, action: str, fields: dict[str, str]) -> dict[str, str]:
    """The encodings the firewall would fill in itself for an ADD of an own Kea option that sends data but no encoding: read from its blank form
    (``get_option`` without a uuid). Nothing to read, or a form that cannot be read: {} (no verdict; the firewall decides)."""
    if kind != "kea_option" or action != "add":
        return {}
    wanted = [encoding for data, encoding, _code in OPTION_DATA_PAIRS if fields.get(data, "").strip() and not fields.get(encoding)]
    if not wanted:
        return {}
    try:
        blank = flatten(kind, await opnsense_client.get_network_item(host, kind, None))
    except OpnsenseAPIError:
        return {}
    return {name: blank[name] for name in wanted if blank.get(name)}


def check_required(kind: str, action: str, fields: dict[str, str]) -> None:
    """A required field of the firewall's model is given on an add and is not emptied by an edit (P2-14): a 422 with the field name before anything
    is read, instead of a 502 after the firewall refused the object."""
    for name in REQUIRED_FIELDS.get(kind, ()):
        if (action == "add" and not fields.get(name, "").strip()) or (action == "set" and name in fields and not fields[name].strip()):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=name)


# DHCP lock-out guard (plan 1.44 WP-18): the (address field, hardware address field) of the two reservation kinds, and the two kinds that
# hand out a range of addresses. Of a Kea subnet only its pools are checked (not the subnet network itself).
RESERVATION_FIELDS = {"dhcp_host": ("ip", "hwaddr"), "kea_reservation": ("ip_address", "hw_address")}
RANGE_KINDS = {"dhcp_range", "kea_subnet"}
# How long the addresses of ONE other firewall may take to resolve; one that is slower counts as "no address known" (never as "no match").
RESOLVE_SECONDS = 3


def _ips(text: str) -> set:
    """The addresses in a field that may hold several (comma or blank separated); what is no address is left out."""
    return {ip for ip in (_ip(part) for part in re.split(r"[,\s]+", text or "") if part) if ip is not None}


def _macs(text: str) -> set[str]:
    """The hardware addresses in a field, lower case with colons ("00-00-5E-00-53-01" and "00:00:5e:00:53:01" are the same device)."""
    return {part.lower().replace("-", ":") for part in re.split(r"[,\s]+", text or "") if part}


def _spans(kind: str, side: dict) -> list[tuple]:
    """The address spans (first, last; both included) a DHCP range object hands out. A text that is no address or pool gives no span:
    the firewall's own validation answers it. IPv6 constructor ranges ("::1000") are read as plain addresses (unchecked)."""
    if kind == "dhcp_range":
        first = _ip(side.get("start_addr", "")) if side.get("start_addr") else None
        last = _ip(side.get("end_addr", "")) if side.get("end_addr") else None
        return [(first, last or first)] if first is not None else []
    spans = []
    for pool in re.split(r"[,\r\n]+", side.get("pools", "") or ""):
        pool = pool.strip()
        if not pool:
            continue
        try:
            if "-" in pool:
                first, last = (ipaddress.ip_address(part.strip()) for part in pool.split("-", 1))
            else:
                inner = ipaddress.ip_network(pool, strict=False)
                first, last = inner.network_address, inner.broadcast_address
        except ValueError:
            continue
        spans.append((first, last))
    return spans


def _in_span(address, span: tuple) -> bool:
    first, last = span
    return first.version == address.version and last.version == address.version and int(first) <= int(address) <= int(last)


def _assess_dhcp_lockout(kind: str, before: dict, after: dict, guard: dict | None, risks: list, warnings: list) -> None:
    """Whether a DHCP change can cut OPNexus (or another registered firewall) off from its address (plan 1.44 WP-18, DESIGN-DHCP 3.1).
    ``guard`` = {"own": the address OPNexus reaches this firewall from, or None; "own_macs": the hardware addresses of its lease;
    "managed": [(name, {addresses})] of the OTHER registered firewalls}. No guard at all counts as "own address unknown". The rules:
      reservation   the old or the new address, or hardware address, is OPNexus's  -> risk dhcp_opnexus_address (acknowledgement);
                    the address is a registered firewall's                          -> risk dhcp_managed_host (acknowledgement);
                    own address unknown                                             -> only a warning (else every reservation would need one)
      range / pool  the old or the new span holds OPNexus's / a registered firewall's address -> the same two risks;
                    own address unknown                                             -> risk dhcp_opnexus_address_unknown (acknowledgement)
    "old" and "new" are both looked at for every action: an add has only a new side, a delete only an old one."""
    guard = guard or {}
    own = guard.get("own")
    own_macs_known = guard.get("own_macs", set()) is not None      # None: the hardware address of OPNexus's lease could not be told
    own_macs = guard.get("own_macs") or set()
    managed = guard.get("managed") or []
    sides = [side for side in (before, after) if side]
    if kind in RESERVATION_FIELDS:
        ip_field, mac_field = RESERVATION_FIELDS[kind]
        ips = {ip for side in sides for ip in _ips(side.get(ip_field, ""))}
        macs = {mac for side in sides for mac in _macs(side.get(mac_field, ""))}
        if own is None:
            warnings.append(_risk("dhcp_opnexus_address_unknown"))
        elif own in ips or bool(own_macs & macs):
            risks.append(_risk("dhcp_opnexus_address", address=str(own)))
        elif not own_macs_known:
            warnings.append(_risk("dhcp_opnexus_mac_unknown"))      # the address does not match, but whether the hardware address does is open
        for name, addresses in managed:
            hit = sorted(str(a) for a in addresses if a in ips)
            if hit:
                risks.append(_risk("dhcp_managed_host", host=name, address=hit[0]))
    elif kind in RANGE_KINDS:
        spans = [span for side in sides for span in _spans(kind, side)]
        if own is None:
            risks.append(_risk("dhcp_opnexus_address_unknown"))
        elif any(_in_span(own, span) for span in spans):
            risks.append(_risk("dhcp_opnexus_address", address=str(own)))
        for name, addresses in managed:
            hit = sorted(str(a) for a in addresses if any(_in_span(a, span) for span in spans))
            if hit:
                risks.append(_risk("dhcp_managed_host", host=name, address=hit[0]))


@memoized
async def _kea_autocollect_default(host: OpnsenseHost) -> str | None:
    """The value of option_data_autocollect a new Kea subnet gets when the change does not name it: what the firewall's blank form says ("1" on
    26.7.10). None when the form cannot be read or has no such field (an older version): then the change is judged as it is."""
    try:
        node = await opnsense_client.get_network_item(host, "kea_subnet", None)
    except OpnsenseAPIError:
        return None
    value = flatten("kea_subnet", node).get("option_data_autocollect") if node else None
    return str(value) if value not in (None, "") else None


KEA_OBJECT_KINDS = ("kea_subnet", "kea_reservation", "kea_option", "kea_peer")


@memoized
async def _kea_manual(host: OpnsenseHost) -> bool | None:
    """Whether Kea runs from a hand-written configuration file (`general.manual_config`): OPNsense then ignores every object saved here (live 1.44 LBC-7).
    None when it cannot be read (no verdict: the firewall's own state decides)."""
    try:
        node = flatten("kea_settings", await opnsense_client.get_settings_item(host, "kea_settings", [kea_settings_guard.MANUAL]))
    except OpnsenseAPIError:
        return None
    if kea_settings_guard.MANUAL not in node:
        return None
    return node[kea_settings_guard.MANUAL] == "1"


@memoized
async def _services_now(host: OpnsenseHost):
    """The DHCP services of the firewall, always read fresh (the cache of the service detection is five minutes old, and a change made a moment ago must
    count). One read for ``_kea_switched_on`` and ``_isc_running`` together."""
    return await dhcp_service.detect(host, fresh=True)


@memoized
async def _kea_switched_on(host: OpnsenseHost) -> bool | None:
    """Whether Kea DHCPv4 is switched on; None when it cannot be told."""
    return (await _services_now(host)).kea.enabled


@memoized
async def _isc_running(host: OpnsenseHost) -> bool | None:
    """Whether ISC dhcpd runs, on ANY interface (live 1.44 LD-1: it holds UDP *:67 and nothing else gets a socket); None when it cannot be told. A plugin
    that is not installed answers False."""
    return (await _services_now(host)).isc.enabled


@memoized
async def _isc_idle(host: OpnsenseHost) -> list[str] | None:
    """The interfaces ISC is set up for while dhcpd does not run (G4 fix M-3: stopped but enabled holds UDP *:67 as soon as it starts again): ``[]`` when
    ISC is not installed, runs (``_isc_running`` says so) or is set up nowhere; None when the configuration could not be read."""
    services = await _services_now(host)
    if services.isc.installed is not True or services.isc.enabled is not False:
        return []
    return await kea_settings_guard.isc_idle_interfaces(host)


_OWN_SEEN_SECONDS = 900                  # how long "the preview knew the address" counts (the person looks at the preview, then confirms)
_own_seen: dict[str, float] = {}         # host id -> when a read last told the address (the preview that showed no risk for it)
_own_lost: set[str] = set()              # host ids whose address the last read at execute could not tell although it was known a moment ago


def own_address_lost(host: OpnsenseHost) -> bool:
    """True once (it is taken back) when the execute step could not read OPNexus's own address although a read had told it a moment ago, so the preview
    the person looked at showed no risk for it (live 1.44 LD-2: one pf state lookup in about 25 failed and the execute asked for a confirmation that
    was never on screen). The caller then answers with the stale-acknowledgement path, so the dialog shows the new risk."""
    key = str(host.id)
    lost = key in _own_lost
    _own_lost.discard(key)
    return lost


@memoized
async def _own_address(host: OpnsenseHost, *, retry: bool = False):
    """The address this firewall sees OPNexus come from (``opnsense_client.own_source_address``), or None when it cannot be told: the
    guard then treats it as unknown, which is the strict side. ``retry`` (the execute step, which decides the write): a second look when the first one
    could not tell (live 1.44 LD-2: the pf state lookup failed once)."""
    text = None
    for _ in range(2 if retry else 1):
        try:
            text = await opnsense_client.own_source_address(host)
        except OpnsenseAPIError:
            text = None
        if text:
            break
    key, now = str(host.id), time.monotonic()
    address = _ip(text) if text else None
    if address is not None:
        _own_seen[key] = now
    elif retry:
        if now - _own_seen.get(key, -_OWN_SEEN_SECONDS) < _OWN_SEEN_SECONDS:
            _own_lost.add(key)
    else:
        _own_seen.pop(key, None)         # the preview itself could not tell: it showed the risk, nothing is a surprise later
    return address


@memoized
async def _own_macs(host: OpnsenseHost, own, *, fresh: bool = False) -> set[str] | None:
    """The hardware address(es) of the lease OPNexus's own address holds on this firewall, for the assessment only: nothing of the lease
    is returned, stored or logged (the rules of dhcp_leases hold). ``None`` = cannot be told: the read was refused by the throttle (one
    per firewall every 10 s, like the lease route; only the time is kept), the firewall did not answer, or the table is longer than the
    guard reads (``GUARD_MAX_ROWS``) and the lease was not among the rows. The caller then treats the hardware address as unknown (a
    warning), never as "none". ``fresh`` (the execute step, which decides the write) reads regardless of the throttle."""
    if dhcp_leases.claim(host.id, "guard_leases", dhcp_leases.THROTTLE_SECONDS, force=fresh):
        return None
    try:
        listed = await dhcp_leases.leases(host, await dhcp_service.detect(host), dhcp_leases.GUARD_MAX_ROWS)
    except OpnsenseAPIError:
        return None
    found = {lease.mac for lease in listed.rows if lease.mac and _ip(lease.address) == own}
    if not found and (listed.stats.get("truncated") or listed.unavailable):
        return None      # the lease may sit in the rows that were not read, or in a service that did not answer
    return found


# The kinds after whose apply the service must still run (the firewall answers an apply with success even when the service refused its new
# configuration and stopped): kind -> service. Live 1.44 (LBC-1): a dnsmasq range added while Kea held UDP port 67 left dnsmasq down ("failed to bind
# DHCP server socket") and the change was reported as verified, so ranges and hosts are in the list too.
RUNNING_AFTER_APPLY = {"kea_subnet": "kea", "kea_reservation": "kea", "kea_option": "kea", "kea_settings": "kea", "kea_peer": "kea",
                       "dnsmasq_option": "dnsmasq", "dnsmasq_boot": "dnsmasq", "dnsmasq_tag": "dnsmasq", "dhcp_range": "dnsmasq", "dhcp_host": "dnsmasq"}
RECHECK_SECONDS = 2        # between two looks: a restart takes a moment
RECHECK_LOOKS = 4          # the first look at once, then three more: up to 6 s after the apply
RECHECK_DEADLINE = 15      # the whole check, however slow the firewall answers (the change is held up for this long at most)


async def _service_stopped(host: OpnsenseHost, service: str) -> bool:
    for look in range(RECHECK_LOOKS):
        if look:
            await asyncio.sleep(RECHECK_SECONDS)
        services = await dhcp_service.detect(host, fresh=True)
        state = services.kea if service == "kea" else services.dnsmasq
        if not (state.enabled is True and state.running is False):
            return False
    return True


async def service_down(host: OpnsenseHost, kind: str) -> str | None:
    """After an apply of a Kea kind or of a dnsmasq range, host, option, boot entry or tag: the service ("kea", "dnsmasq") if it is switched on but does not run
    even after ``RECHECK_LOOKS`` looks (about 6 s), else None. A service that is switched off (by the change itself, or before it) is not "down";
    what cannot be read, or does not answer within ``RECHECK_DEADLINE``, is not reported as down."""
    service = RUNNING_AFTER_APPLY.get(kind)
    if service is None:
        return None
    try:
        return service if await asyncio.wait_for(_service_stopped(host, service), RECHECK_DEADLINE) else None
    except asyncio.TimeoutError:
        return None


def release_guard_throttle(host: OpnsenseHost) -> None:
    """After a change of this firewall went through (H-2): the throttle of the guard's lease read (``_own_macs``) was started by the execute step
    itself, so the preview of the counter-change that follows would be refused for 10 s with "cannot read the lease table" for no reason."""
    dhcp_leases.release(host.id, "guard_leases")
    dhcp_leases.release(host.id, "option_leases")
    dhcp_option_checks.forget(host)     # the objects the cache read are changed now


@memoized
async def _managed_hosts(db: AsyncSession, host: OpnsenseHost) -> list[tuple[str, set]]:
    """(name, addresses OPNexus reaches it by) of every OTHER registered firewall; one whose name does not resolve in time has none."""
    others = (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.id != host.id).order_by(OpnsenseHost.name))).all()

    async def addresses(other: OpnsenseHost) -> set:
        try:
            return await asyncio.wait_for(network_service.management_addresses(other), RESOLVE_SECONDS)
        except asyncio.TimeoutError:
            return set()

    found = await asyncio.gather(*(addresses(other) for other in others))
    return [(other.name, addrs) for other, addrs in zip(others, found) if addrs]


@memoized
async def _lease_read(host: OpnsenseHost, backend: str, *, fresh: bool = False) -> tuple[list, bool] | None:
    """(the addresses of the active leases of one DHCP service ("kea", "dnsmasq"), whether the list is complete), for the assessment only: nothing of a
    lease is returned, stored or logged (the rules of dhcp_leases hold). Not complete = the table is longer than the guard reads, or the service did
    not answer: an address that is not in the list may still have a lease. ``None`` = nothing could be read (refused by the throttle, the firewall
    did not answer)."""
    if dhcp_leases.claim(host.id, "option_leases", dhcp_leases.THROTTLE_SECONDS, force=fresh):
        return None
    try:
        listed = await dhcp_leases.leases(host, await dhcp_service.detect(host, fresh=fresh), dhcp_leases.GUARD_MAX_ROWS)
    except OpnsenseAPIError:
        return None
    found = [ip for lease in listed.rows if lease.backend == backend and (ip := _ip(lease.address)) is not None]
    return found, not (listed.stats.get("truncated") or backend in listed.unavailable)


async def _lease_addresses(host: OpnsenseHost, backend: str, *, fresh: bool = False) -> list | None:
    """The addresses of the active leases of one DHCP service, for the assessment only (see ``_lease_read``). ``None`` = cannot be told (read refused
    by the throttle, the firewall or the service did not answer, or the table is longer than the guard reads and nothing was found in the rows read).
    An EMPTY list means there are none."""
    read = await _lease_read(host, backend, fresh=fresh)
    if read is None:
        return None
    found, complete = read
    return found if (found or complete) else None


async def _boot_clients(host: OpnsenseHost, kind: str, action: str, uuid: str | None, fields: dict, *, fresh: bool) -> bool | None:
    """Whether clients are using the network boot values that a change of ``kind`` touches: True = at least one active lease in the network, False =
    none, None = cannot be told. A dnsmasq boot entry applies to the clients of the interface/tag it names: any active dnsmasq lease counts."""
    backend = DHCP_KINDS[kind]
    leases = await _lease_addresses(host, backend, fresh=fresh)
    if leases is None:
        return None
    if kind == "dnsmasq_boot":
        return bool(leases)
    net = await network_service.get_host_network(host)
    subnet_id = fields.get("subnet")
    if kind == "kea_subnet":
        known = next((s for s in net.kea_subnets if s.uuid == uuid), None)
        text = fields.get("subnet") or (known.subnet if known else "")
    else:
        by_id = next((s for s in net.kea_subnets if s.uuid == subnet_id), None) if subnet_id else None
        known = next((r for r in net.kea_reservations if r.uuid == uuid), None)
        text = by_id.subnet if by_id else (known.subnet if known else "")
    subnet = _network(text) if text else None
    if subnet is None:
        return None
    return any(ip.version == subnet.version and ip in subnet for ip in leases)


async def _reference_labels(host: OpnsenseHost, kind: str) -> dict[str, dict[str, str]]:
    """{field: {id: name}} for the reference fields of ``kind`` from the firewall's own blank form (its choices carry the names). Empty when the form
    cannot be read: the review then shows the ids."""
    try:
        node = await opnsense_client.get_network_item(host, kind, None)
    except OpnsenseAPIError:
        return {}
    out: dict[str, dict[str, str]] = {}
    for name in REFERENCE_FIELDS.get(kind, ()):
        options = node.get(name)
        if isinstance(options, dict):
            out[name] = {k: str(o.get("value", k)) for k, o in options.items() if k and isinstance(o, dict)}
    return out


async def _duplicate(host: OpnsenseHost, kind: str, uuid: str | None, fields: dict) -> list[tuple[str, str]]:
    """[(field, value)] of every unique field of the kind whose value another object already holds (P2-14; a Kea peer has two: name and url), else [] (also
    when the list cannot be read)."""
    wanted = [(name, (fields.get(name) or "").strip()) for name in UNIQUE_FIELDS.get(kind, ())]
    wanted = [(name, value) for name, value in wanted if value]
    if not wanted:
        return []
    try:
        rows = await opnsense_client.search_network_objects(host, kind)
    except OpnsenseAPIError:
        return []
    return [(name, value[:80]) for name, value in wanted
            if any(str(r.get(name, "")).strip() == value and str(r.get("uuid", "")) != (uuid or "") for r in rows)]


async def _dhcp_guard(db: AsyncSession, host: OpnsenseHost, kind: str, fresh: bool = False) -> dict:
    """What ``assess`` needs to tell whether a DHCP change can cut a connection (plan 1.44 WP-18). ``own_macs`` is None when the
    hardware address of OPNexus's lease cannot be told (see ``_own_macs``)."""
    own = await _own_address(host, retry=fresh)
    return {"own": own, "own_macs": await _own_macs(host, own, fresh=fresh) if own is not None and kind in RESERVATION_FIELDS else set(),
            "managed": await _managed_hosts(db, host)}


async def dhcp_context(db: AsyncSession, host: OpnsenseHost, kind: str, action: str, uuid: str | None, fields: dict, *, fresh: bool = False,
                       net=None, ahead: dict | None = None) -> dict:
    """The reads ``assess_dhcp`` needs, for a kind of this module (an empty dict for any other kind). Keys: ``kea_autocollect_default`` (a new
    Kea subnet that does not name the switch), ``dhcp_ha_sync`` (the firewall's role in the config sync of the DHCP service), ``dhcp_guard``
    (what the lock-out guard needs), ``kea_settings`` (P2-15: what the protection of the Kea settings needs, see ``kea_settings_guard``). ``net`` = the
    inventory the preview already has. ``fresh`` (only the execute step): the reads that are throttled for a preview are made anyway. ``ahead``: what the rows
    of a batch before and after this one do to the Kea high availability (1.45 K2, see ``kea_ha_guard.read``), instead of the state the firewall holds now."""
    if kind not in DHCP_KINDS:
        return {}
    context: dict = {}
    if kind == "kea_subnet" and action == "add" and "option_data_autocollect" not in fields:
        context["kea_autocollect_default"] = await _kea_autocollect_default(host)
    context["dhcp_ha_sync"] = await ha_sync_service.sync_role(db, host, DHCP_SYNC_ITEMS[DHCP_KINDS[kind]])
    if kind in RESERVATION_FIELDS or kind in RANGE_KINDS:      # the option kinds cannot cut a connection: no read for the guard
        context["dhcp_guard"] = await _dhcp_guard(db, host, kind, fresh)
    if kind == "kea_settings":
        context["kea_settings"] = await kea_settings_guard.read(
            host, fields, net=net, fresh=fresh, own_address=lambda h: _own_address(h, retry=fresh), lease_read=lambda h, backend, fresh: _lease_read(h, backend, fresh=fresh))
    if kea_ha_guard.concerns(kind, fields):
        context["kea_ha"] = await kea_ha_guard.read(db, host, kind, action, uuid, fields, ahead=ahead)
    if kind in KEA_OBJECT_KINDS:
        context["kea_manual"] = await _kea_manual(host)
    if kind == "dhcp_range" and action == "add":
        context["kea_switched_on"] = await _kea_switched_on(host)
        context["isc_running"] = await _isc_running(host)
        context["isc_idle"] = await _isc_idle(host)
    if kind in dhcp_option_refs.USERS and action == "del" and uuid:
        context["dhcp_refs"] = await dhcp_option_refs.users_of(host, kind, uuid)
    if kind in UNIQUE_FIELDS and action in ("add", "set"):
        context["dhcp_duplicate"] = await _duplicate(host, kind, uuid, fields)
    if kind == "dnsmasq_boot" or (kind in ("kea_subnet", "kea_reservation") and (action == "del" or any(f in fields for f in PXE_FIELDS))):
        context["dhcp_boot_clients"] = await _boot_clients(host, kind, action, uuid, fields, fresh=fresh)
    if kind in REFERENCE_FIELDS and action != "del" and any(f in fields for f in REFERENCE_FIELDS[kind]):
        context["dhcp_labels"] = await _reference_labels(host, kind)
    return context


def change_labels(kind: str, changes: list[dict], net, context: dict | None = None) -> dict[str, dict[str, str]]:
    """H-3: names for values of a preview's ``changes`` that are ids on the firewall. A Kea reservation holds its subnet as the subnet's UUID; the
    dialog shows the network (from ``net.kea_subnets``) and keeps the UUID as a tooltip. The own options and tags a change refers to (P2-14) are named
    from the firewall's own form (``context["dhcp_labels"]``; a field that lists several ids is split). Only ids that are known."""
    out: dict[str, dict[str, str]] = {}
    if kind == "kea_reservation":
        known = {s.uuid: s.subnet for s in net.kea_subnets if s.subnet}
        ids = {value for c in changes if c["field"] == "subnet" for value in (c["before"], c["after"]) if value in known}
        if ids:
            out["subnet"] = {i: known[i] for i in sorted(ids)}
    for field, names in ((context or {}).get("dhcp_labels") or {}).items():
        ids = {part for c in changes if c["field"] == field for value in (c["before"], c["after"]) for part in (value or "").split(",") if part in names}
        if ids:
            out[field] = {i: names[i] for i in sorted(ids)}
    return out


def _assess_dhcp_options(kind: str, action: str, before: dict, after: dict, context: dict, risks: list, warnings: list, blocks: list) -> None:
    """The checks of own options, tags and network boot (P2-14); every one reads only what ``dhcp_context`` put into the context.
      delete of an option or tag that something refers to  -> block dhcp_option_in_use; the users could not all be read -> risk dhcp_option_refs_unknown
      a second option/tag with the same unique value        -> block dhcp_option_duplicate
      a network boot value changes while clients may use it -> warning dhcp_boot_change_affects_clients"""
    refs = context.get("dhcp_refs")
    if action == "del" and refs is not None:
        names, complete = refs
        if names:
            blocks.append(_risk("dhcp_option_in_use", count=len(names), names=", ".join(names[:5])))
        elif not complete:
            risks.append(_risk("dhcp_option_refs_unknown"))
    for field, value in context.get("dhcp_duplicate") or ():
        blocks.append(_risk("dhcp_option_duplicate", field=field, value=value))
    clients = context.get("dhcp_boot_clients", False)
    if clients is not False:
        touched = kind == "dnsmasq_boot" or any((before.get(f) or "") != (after.get(f) or "") for f in PXE_FIELDS)
        if touched:
            warnings.append(_risk("dhcp_boot_change_affects_clients", known=clients is True))


def assess_dhcp(kind: str, action: str, before: dict, after: dict, context: dict, risks: list, warnings: list, blocks: list) -> None:
    """What a change of a DHCP kind risks, appended to the three lists in the order the flow always had (nothing for another kind)."""
    if kind in DHCP_KINDS:
        warnings.append(_risk("dhcp_service_restart", service=DHCP_KINDS[kind]))
        if DHCP_KINDS[kind] == "dnsmasq":
            warnings.append(_risk("dhcp_dnsmasq_reloads_dns_and_filter"))
        dhcp_sync = context.get("dhcp_ha_sync")
        if DHCP_KINDS[kind] == "kea":
            # Kea has no `nosync`: the whole section `OPNsense.Kea` is synchronised, UUIDs stay, and saving here triggers no sync (live L3), so
            # what is written on the receiver is lost at the next sync: a block, like Unbound (plan 1.44 Phase 2, P4). A partner that cannot be
            # read says "unknown": only a warning (a block on a guess would stop every Kea change of a pair with an unreadable node).
            if dhcp_sync is not None and dhcp_sync.role == "receiver":
                blocks.append(_risk("kea_ha_sync_target", source=dhcp_sync.source_host))
            elif dhcp_sync is not None and dhcp_sync.role == "unknown" and dhcp_sync.reason == "sync_target_not_a_peer":
                # P2-02/S-2: nothing is unreadable here, the source syncs to an address that none of the cluster's nodes reports.
                warnings.append(_risk("dhcp_ha_sync_target_unclear", service="kea", source=dhcp_sync.source_host))
            elif dhcp_sync is not None and dhcp_sync.role == "unknown":
                warnings.append(_risk("kea_ha_sync_unknown", hosts=", ".join(dhcp_sync.unreadable)))
        elif dhcp_sync is not None and dhcp_sync.role == "receiver":
            # dnsmasq: only a warning, how the sync treats entries marked `nosync` is not verified (plan 1.44, B1/P6).
            # A partner that cannot be read ("unknown") says nothing here: an unreadable answer is not a reason to warn.
            warnings.append(_risk("dhcp_ha_sync_target", service=DHCP_KINDS[kind], source=dhcp_sync.source_host))
        elif dhcp_sync is not None and dhcp_sync.role == "unknown" and dhcp_sync.reason == "sync_target_not_a_peer":
            # P2-02/S-2: the source syncs to an address that none of the cluster's nodes reports, so whether this one receives is unclear.
            warnings.append(_risk("dhcp_ha_sync_target_unclear", service=DHCP_KINDS[kind], source=dhcp_sync.source_host))
        if context.get("kea_manual") is True:      # read for the Kea object kinds only (dhcp_context)
            # Live 1.44 (LBC-7): with a hand-written Kea configuration OPNsense ignores every object saved here; the change would be reported as done.
            blocks.append(_risk("kea_manual_config"))
        if kind == "dhcp_range":      # the read behind it is made for an add only (dhcp_context)
            # Live 1.44 (LBC-1): dnsmasq binds *:67 and Kea <interface address>:67, so a dnsmasq range added while Kea is on leaves dnsmasq without a socket
            # (it fails to start, and with it DNS where dnsmasq answers it). The firewall's strictbind setting is not read: block regardless of it.
            on = context.get("kea_switched_on", False)
            if on is True:
                blocks.append(_risk("dnsmasq_blocked_by_kea"))
            elif on is None:
                risks.append(_risk("dhcp_kea_state_unknown"))
            # Live 1.44 (LD-1): ISC dhcpd holds *:67 as well, on whatever interface it serves, so dnsmasq would not start next to it either.
            isc = context.get("isc_running", False)
            if isc is True:
                blocks.append(_risk("dnsmasq_blocked_by_isc"))
            elif isc is None:
                risks.append(_risk("dhcp_isc_state_unknown"))
            idle = context.get("isc_idle", [])
            if isc is False and idle is None:           # not running (G4 M-3), but its set-up could not be read: it may be enabled there
                risks.append(_risk("dhcp_isc_state_unknown"))
            elif isc is False and idle:                 # set up, not running: dhcpd takes *:67 when it starts again
                risks.append(_risk("dhcp_isc_configured_inactive", service="dnsmasq", interfaces=kea_settings_guard._names(idle)))
        _assess_dhcp_lockout(kind, before, after, context.get("dhcp_guard"), risks, warnings)
        _assess_dhcp_options(kind, action, before, after, context, risks, warnings, blocks)
        if kind == "kea_settings":
            kea_settings_guard.assess(before, after, context.get("kea_settings"), risks, warnings, blocks)
        kea_ha_guard.assess(kind, action, before, after, context.get("kea_ha"), risks, warnings, blocks)
    # A new subnet whose change does not name the switch gets the firewall's default, which is ON in 26.7.10 (KeaDhcpv4.xml <Default>1</Default>;
    # the design assumed 0): preview reads it from the firewall's blank form (context "kea_autocollect_default").
    autocollect = after["option_data_autocollect"] if "option_data_autocollect" in after else (
        context.get("kea_autocollect_default") if action == "add" else None)
    if kind == "kea_subnet" and action in ("add", "set") and autocollect == "1":
        sent = [f for f in KEA_AUTOCOLLECT_FIELDS if (context.get("sent") or {}).get(f)]
        if sent:
            blocks.append(_risk("kea_autocollect_overrides", fields=", ".join(sent)))
        else:
            warnings.append(_risk("kea_autocollect"))
