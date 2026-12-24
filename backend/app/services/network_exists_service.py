"""Does the object a change dialog is about to create exist on a firewall already? (RV29)

After "add" on one firewall of a pair the dialog offers "Transfer to the partner". Before it shows that button, and again in the preview on the partner,
this module reads the partner LIVE (one search of the kind, plus one read of the matching object when the search row lacks a sent field) and says:

  same       an object with the same natural key AND the same values is there (a second one would be a duplicate)
  different  an object with the same natural key is there, but a sent value differs (``differs`` names the fields)
  absent     nothing with this key
  unknown    the kind has no natural key here, the key is not in the fields, or the firewall cannot be read: never a verdict

RV30: the same read also says whether another object holds a key that the firewall enforces (``check``: a VLAN tag on the interface, a gateway name, an address
of a reservation, ...): the preview of an add BLOCKS then, instead of the firewall refusing only after Apply (backup taken, "rejected" audit entry, raw 502).

Live and not the 15-minute inventory copy on purpose: the entry that was created a second ago must be seen. Reads only; nothing is written.
Fields that name an object of THIS firewall by its uuid (the subnet of a reservation, a tag) are left out of the comparison: the uuid differs between
two firewalls even when the object is the same.
"""
import ipaddress
import logging
from typing import NamedTuple

from app.models.host import OpnsenseHost
from app.services import network_change_service, network_kinds_dhcp, network_kinds_dns, opnsense_client
from app.services.network_kinds_core import SECRET_FIELDS, memoized
from app.services.opnsense_client import OpnsenseAPIError

logger = logging.getLogger(__name__)

# kind -> alternatives of key fields; the first alternative whose fields are all given decides. Row names are the firewall's own (the same as the form's).
NATURAL_KEYS: dict[str, tuple[tuple[str, ...], ...]] = {
    "dns_host": (("hostname", "domain", "rr"),),
    "dns_forward": (("domain",),),
    "dns_dot": (("domain",),),
    "dns_acl": (("name",),),
    "dnsmasq_domain": (("domain",),),
    "dhcp_host": (("hwaddr",), ("ip",), ("host", "domain")),
    "kea_reservation": (("hw_address",), ("ip_address",)),
    "kea_subnet": (("subnet",),),
    "dhcp_range": (("interface", "start_addr", "end_addr"),),
    "kea_option": (("description",),),
    "dnsmasq_tag": (("tag",),),
    "dhcrelay_dest": (("name",),),
    "vlan": (("if", "tag"),),
    "gateway": (("name",),),
    "gateway_group": (("name",),),
    "route": (("network",),),
    "tunable": (("tunable",),),
    # RV30: the kinds that had no key (a second identical entry was written silently)
    "vip": (("interface", "network"),),
    "dns_host_alias": (("host", "hostname", "domain"),),
    "dnsmasq_option": (("type", "option", "option6", "interface", "tag"),),
    "dnsmasq_boot": (("interface", "tag", "filename"),),
    "dhcrelay_relay": (("interface", "destination"),),
}
# Key fields that may be empty (an option for every interface, a boot entry without a tag): an empty value is part of the key then.
OPTIONAL_KEY_FIELDS: dict[str, frozenset[str]] = {
    "dnsmasq_option": frozenset({"option", "option6", "interface", "tag"}), "dnsmasq_boot": frozenset({"interface", "tag"}),
}
# What the firewall enforces (or what would only be a silent second entry): kind -> keys, each (fields, fields that may be empty). Two objects that agree on all fields of
# one key are duplicates; a list field (a MAC, the addresses of a dnsmasq host) agrees when ONE entry is shared. ``address`` is the address of a virtual IP without its prefix.
ENFORCED: dict[str, tuple[tuple[tuple[str, ...], frozenset[str]], ...]] = {
    "kea_reservation": ((("ip_address",), frozenset()), (("subnet", "hw_address"), frozenset())),
    "dhcp_host": ((("ip",), frozenset()), (("hwaddr",), frozenset()), (("host", "domain"), frozenset({"domain"}))),
    "kea_subnet": ((("subnet",), frozenset()),),
    "vlan": ((("if", "tag"), frozenset()),),
    "gateway": ((("name",), frozenset()),),
    "gateway_group": ((("name",), frozenset()),),
    "vip": ((("address",), frozenset()), (("interface", "vhid", "carp"), frozenset())),      # a CARP VHID exists once per interface
    "dns_host_alias": ((("host", "hostname", "domain"), frozenset({"domain"})),),
    "dnsmasq_option": ((("type", "option", "option6", "interface", "tag"), frozenset({"option", "option6", "interface", "tag"})),),
    "dnsmasq_boot": ((("interface", "tag", "filename"), frozenset({"interface", "tag"})),),
    "dhcrelay_relay": ((("interface", "destination"), frozenset()),),
}
_LIST_FIELDS = {"hwaddr", "hw_address", "ip"}      # one shared entry of a comma list is enough
# Fields that hold ids of other objects of the firewall (they differ between two firewalls for the same object), and the parent of an alias.
_LOCAL_REFERENCES = {"subnet", "host_uuid", "interface_uuid"}
_SWITCHES = {"enabled", "disabled", "rfc5424", "addptr", "force", "defaultgw"}      # an empty switch is "off"
MAX_CANDIDATES = 5


class Existence(NamedTuple):
    state: str                 # same | different | absent | unknown
    uuid: str | None = None
    differs: tuple[str, ...] = ()
    via: str = ""              # route: the gateway the existing route with this network uses ("" = none named)


def _norm(field: str, value) -> str:
    """The text two values are compared by: trimmed, case-less, a comma list as a sorted set, a switch as 0/1."""
    text = "" if value is None else str(value).strip()
    if field in _SWITCHES:
        return "1" if text.lower() in ("1", "true", "yes") else "0"
    if "," in text:
        return ",".join(sorted(p.strip().lower() for p in text.split(",") if p.strip()))
    return text.lower()


def _skipped(kind: str, field: str) -> bool:
    return (field in _LOCAL_REFERENCES or field in network_kinds_dhcp.REFERENCE_FIELDS.get(kind, ()) or field in SECRET_FIELDS.get(kind, set())
            or field in network_kinds_dhcp.SECRET_FLAGS)


def _rows_of_kind(kind: str, rows: list[dict]) -> list[dict]:
    out = [r for r in rows if isinstance(r, dict) and not r.get("isAlias")]
    wanted = network_kinds_dns.FORWARD_TYPES.get(kind)
    if wanted:      # forwards and DNS over TLS are one list on the firewall; a row without a type is DNS over TLS (the model default)
        out = [r for r in out if (str(r.get("type") or "") or "dot") == wanted]
    return out


def _prepare(kind: str, row: dict) -> dict:
    """The row as the dialog's fields name it: a virtual IP's list gives address and prefix apart (or as ``address``), the dialog sends ``network``."""
    if kind != "vip":
        return row
    address = str(row.get("address") or "").strip()
    if not address:
        address = str(row.get("subnet") or "").strip()
        bits = str(row.get("subnet_bits") or "").strip()
        address = f"{address}/{bits}" if address and bits and "/" not in address else address
    return {**row, "network": row.get("network") or address}


@memoized
async def _read_rows(host: OpnsenseHost, kind: str) -> list[dict]:
    if kind == "dns_host":
        data = await opnsense_client.search_dns_hosts(host)
        rows = data.get("rows") if isinstance(data, dict) else None
        return [r for r in (rows or []) if isinstance(r, dict)]
    return await opnsense_client.search_network_objects(host, kind)


def _key_of(kind: str, fields: dict) -> tuple[str, ...] | None:
    optional = OPTIONAL_KEY_FIELDS.get(kind, frozenset())
    for alternative in NATURAL_KEYS[kind]:
        if all(str(fields.get(f) or "").strip() for f in alternative if f not in optional) and any(str(fields.get(f) or "").strip() for f in alternative):
            if kind == "dnsmasq_option" and not (str(fields.get("option") or "").strip() or str(fields.get("option6") or "").strip()):
                return None      # an option names a code (IPv4 or IPv6)
            return alternative
    return None


def _key_value(kind: str, field: str, value) -> str:
    text = "" if value is None else str(value).strip().lower()
    if kind == "dns_host" and field == "rr" and not text:
        return "a"      # an override without a type is an A record (the firewall's default)
    return _norm(field, text)


class Check(NamedTuple):
    existence: Existence
    taken: tuple[str, ...] | None = None      # the key (field names) another object holds, a key the firewall enforces; None: nothing in the way
    taken_value: str = ""                     # its value as the form wrote it ("hostname, domain" values, joined)


def _canon(field: str, value) -> str:
    """A value for the comparison of a duplicate key: a subnet in its network form, an address without its prefix; a list as a set; the rest trimmed and case-less."""
    text = "" if value is None else str(value).strip()
    if field == "address" or field == "subnet":
        try:
            if field == "address":
                return str(ipaddress.ip_address(text.split("/")[0].strip()))
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            return text.lower()
    if field in _LIST_FIELDS:
        return ",".join(sorted(p.strip().lower() for p in text.split(",") if p.strip()))
    return text.lower()


def _with_virtual(kind: str, values: dict) -> dict:
    """The fields of an object plus what a duplicate key reads that no field holds: the address of a virtual IP, a CARP flag."""
    if kind != "vip":
        return values
    network = str(values.get("network") or "").strip()
    return {**values, "address": network.split("/")[0] if network else "", "carp": "1" if str(values.get("mode") or "").lower() == "carp" else ""}


def _shares(field: str, left, right) -> bool:
    a, b = _canon(field, left), _canon(field, right)
    if field in _LIST_FIELDS:
        return bool(set(a.split(",")) & set(b.split(","))) if a and b else a == b
    return a == b


def _conflict(kind: str, fields: dict, rows: list[dict], skip: frozenset[str]) -> tuple[tuple[str, ...], str] | None:
    """The first key the firewall enforces that ANOTHER object (not in ``skip``) already holds with the values of ``fields``."""
    wanted = _with_virtual(kind, fields)
    for key, optional in ENFORCED.get(kind, ()):
        if any(not str(wanted.get(f) or "").strip() for f in key if f not in optional) or not any(str(wanted.get(f) or "").strip() for f in key):
            continue
        if kind == "dnsmasq_option" and not (str(wanted.get("option") or "").strip() or str(wanted.get("option6") or "").strip()):
            continue
        if key == ("interface", "vhid", "carp") and wanted.get("carp") != "1":
            continue      # only a CARP address has a VHID
        for row in rows:
            if str(row.get("uuid") or "") in skip or str(row.get("uuid") or "").startswith("$ref:"):
                continue
            held = _with_virtual(kind, row)
            if key == ("interface", "vhid", "carp") and held.get("carp") != "1":
                continue
            if all(_shares(f, wanted.get(f), held.get(f)) for f in key) and all(f in held or f in optional for f in key):
                return tuple(f for f in key if f != "carp"), ", ".join(str(wanted.get(f)) for f in key if f != "carp" and str(wanted.get(f) or "").strip())[:120]
    return None


async def check(host: OpnsenseHost, kind: str, fields: dict, skip: frozenset[str] = frozenset()) -> Check:
    """The verdict for ``fields`` (what a dialog sends for an add) on ``host`` and whether another object holds a key the firewall enforces; never raises: a firewall
    that cannot be read is "unknown" and in nobody's way. ``skip``: uuids an earlier row of the same batch deletes or edits (they are not "in the way")."""
    if kind not in NATURAL_KEYS and kind not in ENFORCED:
        return Check(Existence("unknown"))
    try:
        rows = [_prepare(kind, r) for r in _rows_of_kind(kind, await _read_rows(host, kind))]
    except OpnsenseAPIError:
        return Check(Existence("unknown"))
    except Exception:      # noqa: BLE001 - a hint, never a reason for a failed dialog
        logger.info("exists check of %s on %s failed", kind, host.name)
        return Check(Existence("unknown"))
    rows = [r for r in rows if str(r.get("uuid") or "") not in skip]
    found = await _verdict(host, kind, fields, rows)
    if found.state == "same":
        return Check(found)      # the object is there: a warning (the tick of the dialog), no refusal
    clash = _conflict(kind, fields, rows, skip)
    return Check(found, *(clash or (None, "")))


async def find(host: OpnsenseHost, kind: str, fields: dict, skip: frozenset[str] = frozenset()) -> Existence:
    """The verdict only (the route of the transfer button): same, different, absent or unknown."""
    return (await check(host, kind, fields, skip)).existence


async def _verdict(host: OpnsenseHost, kind: str, fields: dict, rows: list[dict]) -> Existence:
    if kind not in NATURAL_KEYS:
        return Existence("unknown")
    key = _key_of(kind, fields)
    if key is None:
        return Existence("unknown")
    if rows and not any(all(f in r for f in key if not (kind == "dns_host" and f == "rr")) for r in rows):
        return Existence("unknown")      # the list does not carry the key (another version of the firewall): no verdict is better than a wrong "absent"
    wanted = [_key_value(kind, f, fields.get(f)) for f in key]
    matches = [r for r in rows if [_key_value(kind, f, r.get(f)) for f in key] == wanted][:MAX_CANDIDATES]
    if not matches:
        return Existence("absent")
    compared = [f for f, v in fields.items() if f not in key and not _skipped(kind, f) and (str(v).strip() != "" or f in ("enabled",))]
    first_differs: tuple[str, ...] = ()
    for position, row in enumerate(matches):
        values = {f: row[f] for f in compared if f in row}
        missing = [f for f in compared if f not in row]
        if missing:
            try:
                held = await network_change_service.item(host, kind, str(row.get("uuid") or ""))
                values.update({f: held[f] for f in missing if f in held})
            except Exception:      # noqa: BLE001 - the fields that could not be read are not compared
                pass
        differs = tuple(f for f in compared if f in values and _norm(f, values[f]) != _norm(f, fields.get(f)))
        if not differs:
            return Existence("same", str(row.get("uuid") or "") or None)
        if position == 0:
            first_differs = differs
    return Existence("different", str(matches[0].get("uuid") or "") or None, first_differs, str(matches[0].get("gateway") or "").strip() if kind == "route" else "")
