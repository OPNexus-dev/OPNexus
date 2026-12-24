"""OPNsense config.xml -> fixed areas ("sections"): the shared basis of the configuration baseline (A-3..A-5) and the fleet settings matrix (A-7).

Model
-----
* A *path* is the sequence of element names below the root ``<opnsense>`` (``system/user/password``,
  ``OPNsense/Firewall/Filter/rules/rule``). Keys and indices such as ``rule[aaaa-1]`` and attribute names (``@version``) are ignored when a path is
  classified, so the paths produced by :func:`diff_sections` can be classified again.
* ``TABLE`` maps path prefixes to one of ``SECTIONS``. The *longest* matching prefix wins, so ``system/user`` (users) overrides ``system`` (system).
  A node of the file belongs to exactly one area; ``system``, ``OPNsense`` and ``OPNsense/Firewall`` are *split nodes*: they hold no data of their
  own for the area model, their children are placed one by one (their own attributes are not part of any area).
* Anything the table does not know goes to the area ``other`` and is reported in the ``unknown`` list of the results (a hint for tests and for the
  maintainer: the table has to learn that node). ``other`` also holds nodes that are known but belong to no named area (monit, widgets...).
* Firewalls are untrusted: the XML is parsed with defusedxml (no entity expansion, no external entities) through
  ``backup_diff_service.parse_redacted``, which also drops the volatile ``<revision>`` block and replaces every secret / long blob (leaf *and* attribute)
  by a short salted mark ``‹0123456789ab›``. A changed secret therefore still shows up as a change, but neither plain text nor password hashes ever
  leave these functions. The salt is random per call unless given; the two sides of one diff always share it.

Pure functions, no database, standard library plus the already used defusedxml.

API: :func:`section_of`, :func:`is_known`, :func:`split_sections`, :func:`diff_sections`.
"""
import copy
import os
from xml.etree.ElementTree import Element, indent, tostring

from app.services.backup_diff_service import InvalidConfig, parse_redacted

SECTIONS = ("system", "interfaces", "rules", "nat", "aliases", "unbound", "dnsmasq", "kea", "isc", "ipsec", "openvpn", "wireguard", "certs", "users",
            "hasync", "ids", "other")
LABELS = {
    "system": "System", "interfaces": "Interfaces and routing", "rules": "Firewall rules", "nat": "NAT", "aliases": "Aliases", "unbound": "Unbound DNS",
    "dnsmasq": "Dnsmasq", "kea": "Kea DHCP", "isc": "ISC DHCP and router advertisements", "ipsec": "IPsec", "openvpn": "OpenVPN", "wireguard": "WireGuard",
    "certs": "Certificates and CAs", "users": "Users and groups", "hasync": "HA sync", "ids": "IDS/IPS", "other": "Other",
}

_OTHER = "other"
_P = "OPNsense/"

TABLE: dict[str, str] = {
    # system: general settings, time, logging, tunables
    "system": "system", "theme": "system", "ntpd": "system", "syslog": "system", "sysctl": "system", "notifications": "system", "snmpd": "other",
    _P + "Syslog": "system", _P + "cron": "system",
    # users and groups live inside <system>
    "system/user": "users", "system/group": "users", "system/authserver": "users",
    # interfaces, VLANs and the like, addresses, gateways, static routes
    "interfaces": "interfaces", "vlans": "interfaces", "virtualip": "interfaces", "bridges": "interfaces", "laggs": "interfaces", "gifs": "interfaces",
    "gres": "interfaces", "ppps": "interfaces", "wireless": "interfaces", "ifgroups": "interfaces", "staticroutes": "interfaces", "gateways": "interfaces",
    "proxyarp": "interfaces", _P + "Interfaces": "interfaces", _P + "Gateways": "interfaces",
    # firewall: rules, NAT, aliases (NAT models of the newer firewall UI are an assumption, see A-1 notes; an unknown name is reported, not lost)
    "filter": "rules", _P + "Firewall/Filter": "rules",
    "nat": "nat", _P + "Firewall/DNat": "nat", _P + "Firewall/SourceNat": "nat", _P + "Firewall/OneToOne": "nat", _P + "Firewall/Npt": "nat",
    "aliases": "aliases", _P + "Firewall/Alias": "aliases",
    # 1.47 B-1: the labels of rules and aliases are part of the rule set (OPNexus manages them with the rules), so a change of a category shows under "Firewall rules".
    _P + "Firewall/Category": "rules", _P + "Firewall/Lvtemplate": "other",
    # DNS and DHCP
    "unbound": "unbound", _P + "unboundplus": "unbound",
    "dnsmasq": "dnsmasq", _P + "dnsmasq": "dnsmasq",
    _P + "Kea": "kea",
    "dhcpd": "isc", "dhcpdv6": "isc", _P + "DHCRelay": "isc", _P + "radvd": "isc",
    # VPN
    "ipsec": "ipsec", _P + "IPsec": "ipsec", _P + "Swanctl": "ipsec",
    "openvpn": "openvpn", _P + "OpenVPN": "openvpn", _P + "OpenVPNExport": "openvpn",
    _P + "wireguard": "wireguard",
    # certificates
    "cert": "certs", "ca": "certs", "crl": "certs", _P + "trust": "certs", _P + "AcmeClient": "certs",
    "hasync": "hasync",
    # 1.47 B-3: IDS/IPS has an area of its own (IPS can drop traffic; the four-eyes duty by area has "ids" as well)
    _P + "IDS": "ids",
    # known, but no named area
    _P + "monit": "other", _P + "Netflow": "other", _P + "TrafficShaper": "other", _P + "captiveportal": "other",
    _P + "SystemHealth": "other", _P + "Hostwatch": "other", "widgets": "other", "rrd": "other", "load_balancer": "other", "installedpackages": "other",
    "rfc2136": "other", "dyndnses": "other",
}
# Nodes that only contain other nodes of the table: not a unit of their own.
_CONTAINERS = frozenset({"OPNsense", "OPNsense/Firewall"})

MAX_ENTRIES = 500  # entries per area in a diff; more are dropped and the area is marked truncated
MAX_VALUE_LEAVES = 120  # leaves shown for an added/removed subtree (a filter rule has about 55: it is shown whole, RV6)
_STRONG_KEYS = ("uuid", "refid", "tracker", "name", "username", "mac")  # an item that has one of these is shown with it even when it is alone
_KEYS = _STRONG_KEYS + ("ident", "descr", "if", "id")  # the identity of an item of a repeated element


def _split_nodes() -> frozenset:
    split = set(_CONTAINERS)
    for path, area in TABLE.items():
        if any(other.startswith(path + "/") and TABLE[other] != area for other in TABLE):
            split.add(path)
    return frozenset(split)


_SPLIT = _split_nodes()


def _norm(path) -> tuple:
    parts = path.split("/") if isinstance(path, str) else list(path)
    out = []
    for part in parts:
        part = str(part).split("[", 1)[0].strip()
        if part and not part.startswith("@"):
            out.append(part)
    return tuple(out)


def _classify(path: tuple) -> tuple[str, bool]:
    joined = "/".join(path)
    if joined in _CONTAINERS:
        return _OTHER, True
    for end in range(len(path), 0, -1):
        area = TABLE.get("/".join(path[:end]))
        if area:
            return area, True
    return _OTHER, False


def section_of(path) -> str:
    """The area of a path (``"system/user"`` or ``("system", "user")``). Unknown paths give ``"other"``."""
    return _classify(_norm(path))[0]


def is_known(path) -> bool:
    """True when the table has a rule for the path (so ``other`` is a decision, not a fallback)."""
    return _classify(_norm(path))[1]


def _bytes(xml) -> bytes:
    return xml.encode("utf-8") if isinstance(xml, str) else bytes(xml)


def _unknown(root: Element, found: set) -> None:
    def scan(el: Element, path: tuple) -> None:
        if "/".join(path) in _SPLIT:
            for child in el:
                scan(child, path + (child.tag,))
        elif not _classify(path)[1]:
            found.add("/".join(path))
    for child in root:
        scan(child, (child.tag,))


# ── split ──────────────────────────────────────────────────────────────────────────────────────────────────────

def split_sections(xml, salt: bytes | None = None) -> dict:
    """``{"sections": {area: xml text}, "unknown": [path, ...]}``.

    Every area holds the normalised (indented, secrets replaced by marks) subtrees that belong to it, below the original parent elements
    (``<OPNsense><Firewall>...``) inside a ``<section name="area">`` root. Only non-empty areas appear, in the order of ``SECTIONS``.
    Raises ``InvalidConfig`` for anything that is not a parseable, non-oversized OPNsense config.xml."""
    root = parse_redacted(_bytes(xml), salt if salt is not None else os.urandom(16))
    trees: dict[str, Element] = {}
    shells: dict[tuple, Element] = {}

    def shell(area: str, path: tuple) -> Element:
        if area not in trees:
            trees[area] = Element("section", {"name": area})
        parent = trees[area]
        for depth in range(1, len(path) + 1):
            key = (area,) + path[:depth]
            if key not in shells:
                shells[key] = Element(path[depth - 1])
                parent.append(shells[key])
            parent = shells[key]
        return parent

    def place(el: Element, path: tuple) -> None:
        if "/".join(path) in _SPLIT:
            for child in el:
                place(child, path + (child.tag,))
            return
        shell(_classify(path)[0], path[:-1]).append(copy.deepcopy(el))

    for child in root:
        place(child, (child.tag,))
    unknown: set = set()
    _unknown(root, unknown)
    sections = {}
    for area in SECTIONS:
        if area in trees:
            indent(trees[area], space="  ")
            sections[area] = tostring(trees[area], encoding="unicode")
    return {"sections": sections, "unknown": sorted(unknown)}


# ── diff ───────────────────────────────────────────────────────────────────────────────────────────────────────

def _text(el: Element) -> str:
    return (el.text or "").strip()


def _key(el: Element, keys=_KEYS) -> str | None:
    if "uuid" in keys and el.attrib.get("uuid"):
        return el.attrib["uuid"]
    for name in keys:
        child = el.find(name)
        if child is not None and len(child) == 0 and _text(child):
            return _text(child)
    return None


def _items(elements: list) -> list[tuple[str, Element]]:
    """(identity, element) of one repeated tag; the identity is the key of the item (or its text for a leaf), made unique, else its position."""
    out, seen = [], {}
    for index, el in enumerate(elements, 1):
        key = _text(el) if len(el) == 0 else _key(el)
        key = key if key is not None else f"#{index}"
        seen[key] = seen.get(key, 0) + 1
        out.append((key if seen[key] == 1 else f"{key}#{seen[key]}", el))
    return out


def _groups(el: Element) -> dict[str, list]:
    groups: dict[str, list] = {}
    for child in el:
        groups.setdefault(child.tag, []).append(child)
    return groups


def _leaves(el: Element, prefix: str = "", out: dict | None = None) -> dict:
    out = {} if out is None else out
    for tag, items in _groups(el).items():
        for key, child in _items(items) if len(items) > 1 else [(None, items[0])]:
            name = prefix + tag + (f"[{key}]" if key is not None and len(items) > 1 else "")
            if len(child):
                _leaves(child, name + "/", out)
            else:
                out[name] = _text(child)
    return out


def _value(el: Element):
    if len(el) == 0:
        return _text(el)
    leaves = _leaves(el)
    if len(leaves) <= MAX_VALUE_LEAVES:
        return leaves
    cut = dict(list(leaves.items())[:MAX_VALUE_LEAVES])
    cut["…"] = f"+{len(leaves) - MAX_VALUE_LEAVES} more"
    return cut


class _Acc:
    def __init__(self):
        self.sections: dict[str, dict] = {}

    def add(self, area: str, kind: str, entry: dict) -> None:
        sec = self.sections.setdefault(area, {"changed": [], "added": [], "removed": [], "reordered": [], "truncated": False})
        if sum(len(sec[k]) for k in ("changed", "added", "removed", "reordered")) >= MAX_ENTRIES:
            sec["truncated"] = True
            return
        sec[kind].append(entry)


def _j(disp: str, part: str) -> str:
    return f"{disp}/{part}" if disp else part


def _display(tag: str, key: str | None, el: Element | None) -> str:
    return tag if key is None else f"{tag}[{key}]"


def _emit(el: Element, tags: tuple, disp: str, kind: str, acc: _Acc) -> None:
    if "/".join(tags) in _SPLIT:  # a whole node that spans several areas is cut by area
        for tag, items in _groups(el).items():
            for key, child in _items(items):
                shown = key if len(items) > 1 or (len(child) and _key(child, _STRONG_KEYS) is not None) else None
                _emit(child, tags + (tag,), _j(disp, _display(tag, shown if len(child) else None, child)), kind, acc)
        return
    acc.add(_classify(tags)[0], kind, {"path": disp, "value": _value(el)})


def _walk(a: Element, b: Element, tags: tuple, disp: str, acc: _Acc) -> None:
    split = not tags or "/".join(tags) in _SPLIT  # the root element itself belongs to no area
    area = _classify(tags)[0]
    if not split:
        for name in sorted(set(a.attrib) | set(b.attrib)):
            va, vb = a.attrib.get(name), b.attrib.get(name)
            if va == vb:
                continue
            path = f"{disp}/@{name}"
            if va is not None and vb is not None:
                acc.add(area, "changed", {"path": path, "before": va, "after": vb})
            elif va is not None:
                acc.add(area, "removed", {"path": path, "value": va})
            else:
                acc.add(area, "added", {"path": path, "value": vb})
    if len(a) == 0 and len(b) == 0:
        if _text(a) != _text(b) and not split:
            acc.add(area, "changed", {"path": disp, "before": _text(a), "after": _text(b)})
        return
    if (len(a) == 0 and _text(a)) or (len(b) == 0 and _text(b)):  # a value became a container or the other way round
        if not split:
            acc.add(area, "removed", {"path": disp, "value": _value(a)})
            acc.add(area, "added", {"path": disp, "value": _value(b)})
        return
    ga, gb = _groups(a), _groups(b)
    for tag in list(ga) + [t for t in gb if t not in ga]:
        olds, news = ga.get(tag, []), gb.get(tag, [])
        sub = tags + (tag,)
        if len(olds) == 1 and len(news) == 1:
            _walk(olds[0], news[0], sub, _j(disp, tag), acc)
            continue
        ia, ib = dict(_items(olds)), dict(_items(news))
        repeated = len(olds) > 1 or len(news) > 1
        for key, el in ia.items():
            if key not in ib:
                shown = key if len(el) and (repeated or _key(el, _STRONG_KEYS) is not None) else None
                _emit(el, sub, _j(disp, _display(tag, shown, el)), "removed", acc)
        for key, el in ib.items():
            if key not in ia:
                shown = key if len(el) and (repeated or _key(el, _STRONG_KEYS) is not None) else None
                _emit(el, sub, _j(disp, _display(tag, shown, el)), "added", acc)
        common = [k for k in ia if k in ib]
        for key in common:
            _walk(ia[key], ib[key], sub, _j(disp, _display(tag, key if len(ia[key]) else None, ia[key])), acc)
        if common != [k for k in ib if k in ia]:
            acc.add(_classify(sub)[0], "reordered", _j(disp, tag))


def item_sequences(xml, salt: bytes | None = None) -> dict[str, dict[str, tuple[float, int]]]:
    """The position numbers of the items that carry a ``<sequence>`` (filter rules, port forwards, 1:1 NAT ...): ``{tag path of the list: {identity: (sequence, index)}}``.
    ``index`` is the place in the file (it breaks a tie). A list with a ``sequence`` that is not a number is left out. For the comparison of the ORDER of two
    configurations (``baseline_compare``): the numbers themselves are of no interest when only the numbering changed."""
    salt = salt if salt is not None else os.urandom(16)
    out: dict[str, dict[str, tuple[float, int]]] = {}
    broken: set[str] = set()

    def scan(el: Element, tags: tuple) -> None:
        for tag, items in _groups(el).items():
            sub = tags + (tag,)
            for key, child in _items(items):
                seq = child.find("sequence")
                if len(child) and seq is not None and len(seq) == 0 and _text(seq) != "":
                    name = "/".join(sub)
                    try:
                        out.setdefault(name, {})[key] = (float(_text(seq)), len(out.get(name, {})))
                    except ValueError:
                        broken.add(name)
                if len(child):
                    scan(child, sub)

    scan(parse_redacted(_bytes(xml), salt), ())
    return {name: rows for name, rows in out.items() if name not in broken}


def diff_sections(old_xml, new_xml, salt: bytes | None = None) -> dict:
    """Per-area difference of two configurations of the same firewall (older first).

    ``{"identical": bool, "sections": {area: {"changed": [{"path", "before", "after"}], "added": [{"path", "value"}], "removed": [{"path", "value"}],
    "reordered": [path of a list whose items changed order], "truncated": bool}}, "unknown": [path, ...]}``. Only areas with a difference appear.
    ``value`` is a string for a single value or ``{relative path: value}`` for a whole added/removed item. Items of a repeated element are matched by
    their identity (uuid, refid, name...), not by position; secrets show up only as marks."""
    salt = salt if salt is not None else os.urandom(16)
    old, new = parse_redacted(_bytes(old_xml), salt), parse_redacted(_bytes(new_xml), salt)
    acc = _Acc()
    _walk(old, new, (), "", acc)
    unknown: set = set()
    _unknown(old, unknown)
    _unknown(new, unknown)
    sections = {area: acc.sections[area] for area in SECTIONS if area in acc.sections}
    return {"identical": not sections, "sections": sections, "unknown": sorted(unknown)}
