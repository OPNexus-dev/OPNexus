"""The ISC dhcpd configuration, read from a config.xml (1.44, WP-14). Pure: bytes in, model out, no I/O, nothing stored.

The ISC plugin (os-isc-dhcp) has no API for its settings (DESIGN-DHCP 1.1): ranges and static assignments exist only in the `<dhcpd>`
section of config.xml. OPNexus reads that section and shows it; it never writes it.

Only named fields are taken (a whitelist), everything else in the file (passwords, keys, other sections) is dropped without being looked
at. Static assignments carry MAC addresses and names: personal data, see services/dhcp_leases.py for how they are handled.

Shape of the section (fixture config_isc_dhcp.xml: interface keys, `range`, `staticmap` as the plugin's services_dhcp.php writes them,
rebuilt from that source, not read from a live firewall): `<dhcpd><lan><enable>1</enable><range><from/><to/></range>
<defaultleasetime/><maxleasetime/><gateway/><domain/><dnsserver/>...<staticmap><mac/><ipaddr/><hostname/><descr/><dnsserver/></staticmap>`.
P2-13 (move ISC -> Kea): the parser also reads, per interface, pool and assignment, the option keys of the plugin's forms (`services_dhcp.php`,
`services_dhcp_edit.php`, read from the plugin source, UNCHECKED against a live ISC: `config_isc_dhcp_full.xml` from step L-A0 does not exist yet), the
behaviour flags, the number options and the network of the interface (`<interfaces><lan><ipaddr/><subnet/>`). These extra fields are `exclude`d from
every API answer. SECRETS ARE NEVER READ: `ddnsdomainkey` and `omapikey` are not looked at at all (the DDNS key NAME, the algorithm and the fact that an
`omapi*` element exists are taken; `failover_peerip` and the MAC allow/deny lists are only tested for "set"). `netboot` (the switch that makes the
plugin send next-server, filename* and rootpath, UNCHECKED against a live ISC) is read as a flag. At most MAX_STATICMAPS_TOTAL assignments are read over
all interfaces (every one carries a whole options object); the rest is dropped and the interface says `truncated`.

UNCHECKED: whether a disabled interface is written as `<enable>0</enable>` or has no `<enable>` at all (here: no element, or 0/false/no,
means disabled; an empty `<enable/>` counts as enabled, as the legacy code tested only for the element), and the additional pools
(`<pool>`), which the model does not show.
"""
from __future__ import annotations

import ipaddress

import defusedxml.ElementTree as safe_ET
from defusedxml import DefusedXmlException

from app.schemas.dhcp import IscConfig, IscInterface, IscNumberOption, IscOptions, IscPool, IscStaticMap
from app.services.compliance_service import MAX_CONFIG_BYTES
from app.services.text_clean import text_clean

MAX_INTERFACES = 64
MAX_STATICMAPS = 2000          # per interface
MAX_STATICMAPS_TOTAL = 5000    # all interfaces together (P2-13 S6: every assignment carries a whole options object; the rest is cut and noted in `truncated`)
MAX_DNS_SERVERS = 8
MAX_POOLS = 64                 # per interface (P2-13)
MAX_NUMBER_OPTIONS = 64        # per interface (P2-13)

# The scalar option keys of an interface, a pool and an assignment, and the list keys (the plugin stores up to two entries of each; the parser takes 8).
_OPTION_TEXT_KEYS = ("gateway", "domain", "domainsearchlist", "defaultleasetime", "maxleasetime", "tftp", "bootfilename", "nextserver", "filename", "filename32",
                     "filename64", "filename32arm", "filename64arm", "filenameipxe", "rootpath", "ldap", "wpad", "interface_mtu", "ddnsdomain")
_OPTION_LIST_KEYS = ("dnsserver", "ntpserver", "winsserver")
_OFF = ("0", "false", "no", "off")


class IscConfigError(ValueError):
    """The file cannot be read as an OPNsense config.xml. The message never contains file content."""


def _clean(text: str | None, limit: int = 128) -> str:
    return text_clean(text or "", limit)       # control, bidi and zero-width characters out (Q7-13), then cut


def _text(node, tag: str, limit: int = 128) -> str:
    child = node.find(tag)
    return _clean(child.text if child is not None else "", limit)


def _seconds(node, tag: str) -> int | None:
    value = _text(node, tag, 12)
    # isascii + isdecimal, not isdigit: "²" is a digit for isdigit() but int() refuses it, and the whole page would fail with a 500
    return int(value) if value.isascii() and value.isdecimal() else None


def _enabled(node) -> bool:
    flag = node.find("enable")
    return flag is not None and _clean(flag.text).lower() not in ("0", "false", "no", "off")


def _flag(node, tag: str) -> bool:
    """The element exists and its text is not an "off" word. An empty element counts as set (PHP wrote `<denyunknown/>` for a true boolean)."""
    child = node.find(tag)
    return child is not None and _clean(child.text, 16).lower() not in _OFF


def _set(node, tag: str) -> bool:
    """The element has a non-empty text. The text itself is not kept (for values that are only "set yes/no": the failover peer, MAC lists)."""
    child = node.find(tag)
    return child is not None and bool(_clean(child.text, 8))


def _options(node) -> IscOptions:
    values: dict = {key: _text(node, key, 255 if key in ("domainsearchlist", "tftp", "bootfilename", "filename", "rootpath", "ldap") else 64)
                    for key in _OPTION_TEXT_KEYS}
    for key in _OPTION_LIST_KEYS:
        values[key] = [v for v in (_clean(e.text, 64) for e in node.findall(key)) if v][:MAX_DNS_SERVERS]
    return IscOptions(**values)


def _pool(node) -> IscPool:
    rng = node.find("range")
    return IscPool(range_from=_text(rng, "from", 64) if rng is not None else "", range_to=_text(rng, "to", 64) if rng is not None else "", opts=_options(node),
                   other_settings=any((_flag(node, "denyunknown"), _flag(node, "ignoreuids"), _flag(node, "ddnsupdate"), _set(node, "mac_allow"), _set(node, "mac_deny"))),
                   access_control=any((_flag(node, "denyunknown"), _set(node, "mac_allow"), _set(node, "mac_deny"))))


def _number_options(node) -> tuple[list[IscNumberOption], bool]:
    container = node.find("numberoptions")
    items = container.findall("item") if container is not None else []
    return ([IscNumberOption(number=_text(i, "number", 8), type=_text(i, "type", 32).lower(), value=_text(i, "value", 255)) for i in items[:MAX_NUMBER_OPTIONS]],
            len(items) > MAX_NUMBER_OPTIONS)


def _network_of(interfaces_node, key: str) -> tuple[str, int | None, str]:
    """(address, prefix, description) of the interface `key` in `<interfaces>`: the address only when it is a static IPv4 address ("dhcp", "pppoe" and
    the like give ""), the prefix only with it."""
    if interfaces_node is None:
        return "", None, ""
    node = next((c for c in list(interfaces_node) if c.tag == key), None)
    if node is None:
        return "", None, ""
    label = _text(node, "descr", 64)
    address = _text(node, "ipaddr", 64)
    prefix = _seconds(node, "subnet")
    try:
        ipaddress.IPv4Address(address)
    except ValueError:
        return "", None, label
    return (address, prefix, label) if prefix is not None and 0 <= prefix <= 32 else ("", None, label)


def _interface_off(interfaces_node, key: str) -> bool:
    """H5 (c): the interface exists in `<interfaces>` but is switched off there (no `<enable>`, or an "off" word). The ISC checkbox of such an interface does
    nothing: dhcpd.inc serves only the interfaces `get_configured_interface_with_descr()` lists, and these are the enabled ones (UNCHECKED live: that a disabled
    interface really has no `<enable>` element in config.xml; the interface list of the firewall tests `isset($config['interfaces'][$if]['enable'])` everywhere).
    An interface that is not in `<interfaces>` at all (or a file without the section) is NOT judged off: a partial file says nothing."""
    if interfaces_node is None:
        return False
    node = next((c for c in list(interfaces_node) if c.tag == key), None)
    return node is not None and not _enabled(node)


def _interface(key: str, node, interfaces_node=None, budget: list[int] | None = None) -> IscInterface:
    """`budget`: a one-element list with the number of assignments the whole file may still add (None = no total limit; `parse` passes one)."""
    maps = []
    entries = node.findall("staticmap")
    allowed = min(MAX_STATICMAPS, budget[0]) if budget is not None else MAX_STATICMAPS
    if budget is not None:
        budget[0] -= min(len(entries), allowed)
    for entry in entries[:allowed]:
        maps.append(IscStaticMap(mac=_text(entry, "mac", 32).lower(), ipaddr=_text(entry, "ipaddr", 64), hostname=_text(entry, "hostname", 253),
                                 description=_text(entry, "descr", 255), own_dns=bool(_text(entry, "dnsserver", 64)),
                                 cid=_text(entry, "cid", 128), arp_static=_flag(entry, "arp_table_static_entry"), opts=_options(entry)))
    pools = [_pool(p) for p in node.findall("pool")[:MAX_POOLS]]
    numberoptions, numberoptions_cut = _number_options(node)
    truncated = [name for name, cut in (("pools", len(node.findall("pool")) > MAX_POOLS), ("numberoptions", numberoptions_cut),
                                         ("staticmaps", len(entries) > allowed)) if cut]
    net_ip, net_prefix, net_label = _network_of(interfaces_node, key)
    servers = [s for s in (_clean(e.text, 64) for e in node.findall("dnsserver")) if s][:MAX_DNS_SERVERS]
    first = node.find("range")
    return IscInterface(
        if_=_clean(key, 32), enabled=_enabled(node), iface_off=_interface_off(interfaces_node, key),
        range_from=_text(first, "from", 64) if first is not None else "", range_to=_text(first, "to", 64) if first is not None else "",
        default_lease=_seconds(node, "defaultleasetime"), max_lease=_seconds(node, "maxleasetime"),
        domain=_text(node, "domain", 253), dns_servers=servers, gateway=_text(node, "gateway", 64), staticmaps=maps,
        label=net_label or _text(node, "descr", 64), net_ip=net_ip, net_prefix=net_prefix, opts=_options(node), pools=pools, numberoptions=numberoptions,
        denyunknown=_flag(node, "denyunknown"), ignoreuids=_flag(node, "ignoreuids"), staticarp=_flag(node, "staticarp"),
        mac_filter=_set(node, "mac_allow") or _set(node, "mac_deny"), minsecs=_text(node, "minsecs", 12), netmask=_text(node, "netmask", 16),
        failover=_set(node, "failover_peerip"), ddns_enabled=_flag(node, "ddnsupdate"), ddns_domain=_text(node, "ddnsdomain", 253),
        ddns_primary=_text(node, "ddnsdomainprimary", 253), ddns_keyname=_text(node, "ddnsdomainkeyname", 128),
        ddns_algorithm=_text(node, "ddnsdomainalgorithm", 32),
        # only the NAME of the element is looked at: the key (`omapikey`) and every other value of it stay unread
        omapi=any(isinstance(child.tag, str) and child.tag.startswith("omapi") for child in node), netboot=_flag(node, "netboot"), truncated=truncated)


def parse(xml_bytes: bytes) -> IscConfig:
    """The `<dhcpd>` section of a config.xml (IPv4 only; `<dhcpdv6>` is a different section). A file without the section gives no
    interfaces. Raises IscConfigError for a file that is empty, larger than the limit of the security check, not XML or not a config.xml."""
    if not xml_bytes or not xml_bytes.strip() or len(xml_bytes) > MAX_CONFIG_BYTES:
        raise IscConfigError("config.xml missing or too large")
    try:
        root = safe_ET.fromstring(xml_bytes)
    except (safe_ET.ParseError, DefusedXmlException, ValueError):
        # defusedxml refuses entity tricks (DefusedXmlException); the exception text may quote the file, so it is not passed on
        raise IscConfigError("config.xml cannot be read") from None
    if root.tag != "opnsense":
        raise IscConfigError("not an OPNsense config.xml")
    section = root.find("dhcpd")
    try:
        nets = root.find("interfaces")
        budget = [MAX_STATICMAPS_TOTAL]
        interfaces = [] if section is None else [_interface(child.tag, child, nets, budget) for child in list(section)[:MAX_INTERFACES]]
        return IscConfig(interfaces=interfaces)
    except Exception:
        # whatever a strange value does while the model is built: one error type the routes already answer with "unavailable" (no text of the file)
        raise IscConfigError("config.xml cannot be read") from None
