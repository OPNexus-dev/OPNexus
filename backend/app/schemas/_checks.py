"""Cheap, clear-cut format checks for the fields of the draft forms (RV9 B1).

OPNsense refuses a bad value only at roll-out, which is late: a draft that says "not-an-ip" looks fine in the list. These
helpers let the schemas of the forms (the Create/Edit bodies, never the Read side and never the adopt paths that copy
firewall data) refuse the unmistakable cases at save time with a sentence that names the field.

Rule of thumb: only what can be checked cheaply and without doubt. Whatever a check cannot decide (a value with a
``{{VARIABLE}}`` placeholder, an alias type that is not checked, a name that may be an alias) passes, OPNsense stays the
authority. The texts are German source text of the server (see frontend/lib/i18n/serverMessages.ts for the English).
"""
import ipaddress
import re
from urllib.parse import urlsplit

# A host name or an alias name: labels of letters, digits, underscore and hyphen, dots between them.
_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
_HOSTNAME = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*\.?\Z")
_DOTTED_NUMBERS = re.compile(r"^\d+(?:\.\d+){3}\Z")            # looks like an IPv4 address: it has to be one
# One definition of the characters of an alias name, for the alias form (schemas/alias.py) and for every rule field that may name an alias (late review L2: a name
# that starts with a digit, ``1web``, is a valid alias and must be accepted as a source, destination or port as well).
NAME_CHARS = "A-Za-z0-9_"
# RV18b N1: what OPNsense accepts as the name of an alias it CREATES: a letter or an underscore first, then letters, digits and underscores, 32 characters at most
# ("The name must start with a letter or single underscore, be less than 32 characters and only consist of alphanumeric characters or underscores"). A new or edited
# alias is refused here instead of at the roll-out. Rule fields keep ``NAME_CHARS`` (``_NAME``): they may name an alias that exists on the firewall, whatever it is
# called, and the schema cannot know which ones exist.
ALIAS_NAME_MAX = 32
ALIAS_NAME_PATTERN = rf"^[A-Za-z_][{NAME_CHARS}]{{0,{ALIAS_NAME_MAX - 1}}}$"      # the pattern of AliasCreate.name (pydantic's own regex engine: ``$`` is the very end there)
_NAME = re.compile(rf"^[{NAME_CHARS}][{NAME_CHARS}-]{{0,63}}\Z")  # alias name, interface name, "lannet", "opt1net", "bogons" (a hyphen is tolerated: OPNsense is the judge of alias names)
_LETTER = re.compile(r"[A-Za-z_]")
_PLACEHOLDER = re.compile(r"\{\{[^{}]*\}\}")                  # a site variable: filled per firewall later, cannot be judged now
_BASE64_KEY = re.compile(r"^[A-Za-z0-9+/]{43}=\Z")             # 32 bytes in Base64: a WireGuard key


def has_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.search(value))


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def is_cidr(value: str) -> bool:
    """An address with a prefix length (``192.0.2.1/24``, host bits may be set: that is how a tunnel address is written)."""
    if "/" not in value:
        return False
    try:
        ipaddress.ip_interface(value)
    except ValueError:
        return False
    return True


def is_ip_or_cidr(value: str) -> bool:
    return is_ip(value) or is_cidr(value)


def is_hostname(value: str) -> bool:
    if len(value) > 253 or not _HOSTNAME.match(value):
        return False
    return not _DOTTED_NUMBERS.match(value) or is_ip(value)    # "999.1.1.1" is a bad address, not a host name


def is_name(value: str) -> bool:
    # a name needs a letter or an underscore somewhere: "80", "80-" or "1-2-3" are numbers or ranges (a port, or nothing), never the name of an alias
    return bool(_NAME.match(value)) and _LETTER.search(value) is not None


def is_port_number(value: str) -> bool:
    return value.isascii() and value.isdigit() and 1 <= int(value) <= 65535


def is_port_or_range(value: str) -> bool:
    """``80``, ``8000-8100`` (OPNsense also writes a range with a colon)."""
    parts = re.split(r"[-:]", value)
    if len(parts) == 1:
        return is_port_number(value)
    return len(parts) == 2 and all(is_port_number(p) for p in parts) and int(parts[0]) <= int(parts[1])


def comma_list(value: str) -> list[str]:
    return [part.strip() for part in value.split(",")]


def ip_or_cidr_list_ok(value: str) -> bool:
    """One or more addresses or networks, separated by commas (a WireGuard tunnel address, the allowed IPs of a peer)."""
    if has_placeholder(value):
        return True
    items = comma_list(value)
    return all(item and is_ip_or_cidr(item) for item in items)


def address_or_host_ok(value: str) -> bool:
    """An IPsec endpoint: an address, a host name, ``%any``, an address range or a network; several separated by commas."""
    if has_placeholder(value):
        return True
    for item in comma_list(value):
        if item == "%any" or is_ip_or_cidr(item) or is_hostname(item):
            continue
        low, dash, high = item.partition("-")                  # an address range
        if dash and is_ip(low.strip()) and is_ip(high.strip()):
            continue
        return False
    return True


def key_ok(value: str) -> bool:
    return bool(_BASE64_KEY.match(value))


def mtu_ok(value: str) -> bool:
    return value == "" or (value.isascii() and value.isdigit() and 68 <= int(value) <= 65535)


def keepalive_ok(value: str) -> bool:
    """The persistent keepalive of a WireGuard peer in seconds: empty (none), 0 (off) up to 65535; a placeholder passes."""
    return value == "" or has_placeholder(value) or (value.isascii() and value.isdigit() and int(value) <= 65535)


def ip_list_ok(value: str) -> bool:
    """Empty, or one or more IP addresses (no networks), separated by commas and/or blanks (the DNS servers of a WireGuard interface); a placeholder passes."""
    if value == "" or has_placeholder(value):
        return True
    items = [item for item in re.split(r"[,\s]+", value) if item]
    return bool(items) and all(is_ip(item) for item in items)


def net_field_ok(value: str) -> bool:
    """Source/destination of a firewall rule: ``any``, ``(self)``, an alias or interface name (``lannet``), an address or a network; a leading ``!`` negates
    it, several can be separated by commas (``10.1.2.3,!10.9.0.0/16``). Anything with a placeholder passes."""
    if has_placeholder(value):
        return True
    for raw in comma_list(value):
        item = raw[1:].strip() if raw.startswith("!") else raw
        if not (item in ("any", "(self)") or is_name(item) or is_ip_or_cidr(item)):
            return False
    return True


def port_field_ok(value: str | None) -> bool:
    """Port of a firewall rule: empty, a number, a range ``a-b`` or an alias name."""
    if value is None or value.strip() == "" or has_placeholder(value):
        return True
    item = value.strip()
    return is_port_or_range(item) or is_name(item)


def is_web_address(value: str) -> bool:
    """A line of a URL alias: http(s), a host, no blank (the firewall splits its list at blanks)."""
    if any(c.isspace() or c in '"<>\\' for c in value):
        return False
    try:
        parts = urlsplit(value)
        parts.port                                             # a port that is no number raises here
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.hostname)


_COUNTRY = re.compile(r"^(?:[A-Z]{2})\Z")                     # ISO 3166 code, or "EU" (addresses MaxMind gives to no country); the firewall knows the list


def is_country_code(value: str) -> bool:
    return bool(_COUNTRY.match(value))


def host_prefix(alias_type: str, line: str) -> tuple[int, bool] | None:
    """(prefix length, is it one single address) when a line of a HOST alias is an address with a prefix length, else None. OPNsense accepts none of them, not
    even /32 or /128, with or without ``!`` (measured on 26.7: ``Entry "192.0.2.7/32" is not a valid hostname, IP address or range.``)."""
    item = line[1:] if line.startswith("!") else line
    if alias_type != "host" or has_placeholder(line) or not is_cidr(item):
        return None
    network = ipaddress.ip_interface(item)
    return network.network.prefixlen, network.network.prefixlen == network.max_prefixlen


def alias_line_ok(alias_type: str, line: str) -> bool | None:
    """One content line of an alias. None = this type is not checked here (never reject what cannot be judged cheaply)."""
    if has_placeholder(line):
        return True
    if alias_type in ("host", "network"):
        item = line[1:] if line.startswith("!") else line
        if alias_type == "host" and is_cidr(item):
            return False              # OPNsense refuses any prefix length in a host alias (``host_prefix`` names it)
        if is_ip_or_cidr(item) or is_hostname(item):
            return True
        low, dash, high = item.partition("-")                  # an address range, as OPNsense takes it in host aliases
        return bool(dash and is_ip(low) and is_ip(high))
    if alias_type == "port":
        return is_port_or_range(line) or is_name(line)
    return None
