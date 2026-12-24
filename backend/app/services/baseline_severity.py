"""1.47 A-4: how serious a deviation from the configuration baseline is. Fixed rules, no AI, no setting (only the threshold of the alarm is one).

The nightly comparison (``baseline_compare``) finds entries (a changed value, an added or removed item, a list that changed order). This module gives
each ENTRY a level, ``high`` / ``medium`` / ``low``; the level of an area is the highest of its entries, the level of a firewall the highest of its areas.
The table is code on purpose: a reviewer can read why something is "high", and every line has a test (``tests/test_baseline_severity.py``).

* **Area table** (:data:`AREA_SEVERITY`): what an area can do when changed by hand. Rules, NAT, users, certificates, HA sync, interfaces and the VPN
  areas decide what gets through or who gets in (high); aliases, DNS, DHCP and the general system settings change names and addresses (medium); the rest
  (IDS, monitoring, widgets, whatever is unknown) is low.
* **Path exceptions** (:data:`PATH_RULES`): the longest matching path prefix beats the area. The way into the firewall itself (``system/webgui``,
  ``system/ssh``) is high although ``system`` is medium; time, syslog and NTP settings are low.
* **Downgrades** (per entry, never for a list that was cut at 500 entries): only a description changed, only the ``@version`` of a model changed
  (a firmware update), or only the identifier of an object is new (``rekeyed``, see ``baseline_compare``).
* **Not here:** "expected" (a change OPNexus rolled out itself, the baseline is never updated by it) is decided by the service; it has its own level
  ``expected`` that never alarms.

Item keys in a path (``rule[uuid]``) are data from an untrusted firewall: they are removed before matching, and a path that still has a bracket afterwards
is not matched against the exceptions (the area level applies).
Pure functions, standard library only.
"""
import re

RULESET_VERSION = 3            # raise whenever a line below changes: the nightly comparison then recomputes every firewall once

LEVELS = ("low", "medium", "high")
_RANK = {"low": 1, "medium": 2, "high": 3}
EXPECTED = "expected"          # rolled out by OPNexus itself (service); rank 0 = never counts
DEFAULT_THRESHOLD = 2          # "alarm from: medium"

AREA_SEVERITY: dict[str, tuple[str, str]] = {
    "rules": ("high", "area_rules"),            # changes what gets through (also the categories that label the rules)
    "nat": ("high", "area_nat"),                # opens or redirects traffic
    "users": ("high", "area_users"),            # access to the firewall
    "certs": ("high", "area_certs"),            # trust, web interface certificate, VPN
    "hasync": ("high", "area_hasync"),          # what is copied to the partner
    "interfaces": ("high", "area_interfaces"),  # cabling, management path, routes
    "ipsec": ("high", "area_vpn"), "openvpn": ("high", "area_vpn"), "wireguard": ("high", "area_vpn"),   # ways in from outside
    "aliases": ("medium", "area_aliases"),      # acts through the rules that use them
    "unbound": ("medium", "area_dns_dhcp"), "dnsmasq": ("medium", "area_dns_dhcp"), "kea": ("medium", "area_dns_dhcp"), "isc": ("medium", "area_dns_dhcp"),
    "system": ("medium", "area_system"),
    "ids": ("medium", "area_ids"),              # IDS/IPS (the file OPNsense/IDS; IPS can drop traffic, see the path rule below)
    "other": ("low", "area_other"),             # monitoring, widgets, whatever the table does not know
}

# (path prefix as element names, level, reason). The longest prefix that matches wins over the area.
PATH_RULES: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (("system", "webgui"), "high", "path_management"),            # the web interface: protocol, port, listen address
    (("system", "ssh"), "high", "path_management"),
    (("system", "disableconsolemenu"), "high", "path_management"),
    (("OPNsense", "IDS"), "medium", "path_ids"),
    (("OPNsense", "Syslog"), "low", "path_time_log"),
    (("ntpd",), "low", "path_time_log"),
    (("system", "timezone"), "low", "path_time_log"),
)

REKEYED = ("low", "down_rekeyed")     # the same object under a new identifier (a re-created rule): visible, no alarm

_KEY = re.compile(r"\[[^\]]*\]")
_DESCRIPTION_LEAVES = ("descr", "description")


def rank(level) -> int:
    """3 high, 2 medium, 1 low, 0 for ``expected`` and anything else."""
    return _RANK.get(level, 0)


def at_least(level, threshold: int) -> bool:
    return rank(level) >= threshold


def threshold_level(value) -> str:
    """The level name of the setting (1 low, 2 medium, 3 high); anything else is the default (medium)."""
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = DEFAULT_THRESHOLD
    return {1: "low", 2: "medium", 3: "high"}.get(number, "medium")


def _segments(path: str):
    plain = _KEY.sub("", path)
    if "[" in plain or "]" in plain:
        return None
    return [s for s in plain.split("/") if s]


def _path_rule(parts):
    best = None
    for prefix, level, reason in PATH_RULES:
        if tuple(parts[:len(prefix)]) == prefix and (best is None or len(prefix) > len(best[0])):
            best = (prefix, level, reason)
    return best


def entry_severity(area: str, kind: str, path: str, before=None, after=None) -> tuple[str, str]:
    """``(level, reason code)`` of one entry. ``kind`` is changed / added / removed / reordered; ``before`` and ``after`` (or the value of an added or
    removed entry) are only needed for the downgrades and are never kept."""
    parts = _segments(path)
    base = AREA_SEVERITY.get(area, AREA_SEVERITY["other"])
    if parts:
        rule = _path_rule(parts)
        if rule is not None:
            base = (rule[1], rule[2])
        last = parts[-1]
        value = after if kind == "changed" else before
        if last in _DESCRIPTION_LEAVES and not isinstance(value, dict) and not isinstance(before, dict) and not isinstance(after, dict):
            return "low", "down_descr"
        if kind == "changed" and last == "@version":
            return "low", "down_version"
    return base


def section_severity(area: str, entries: list[dict], truncated: bool) -> str:
    """The level of an area: the highest of its entries (each has a ``severity``). A list that was cut at the entry limit can hide entries, so it is
    never below the table level of the area."""
    level = max((e["severity"] for e in entries), key=rank, default=None)
    if truncated or level is None:
        floor = AREA_SEVERITY.get(area, AREA_SEVERITY["other"])[0]
        level = floor if level is None or rank(floor) > rank(level) else level
    return level
