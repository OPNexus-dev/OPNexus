"""The DNS kinds of the network change flow: Unbound (host overrides, host aliases, forwards, DNS over TLS, access lists, settings) and the DNS side
of dnsmasq (domain overrides, settings) (1.44 Phase 2, P2-00, P2-16, P2-17).

Data (``FIELDS``, ``OBJECT_COLUMNS``, ``SECTION``, ``DIGITS_ONLY``, ``DNS_KINDS``, ``FORWARD_TYPES``), the check of what a change of these kinds
risks (``assess_dns``) and the reads that check needs (``dns_context``). Moved out of ``network_change_service`` without a change of behaviour;
the flow merges the tables and calls the two hooks. Later packages add kinds and checks HERE, not in the flow.
"""
import asyncio
import ipaddress
import json
import re
from typing import NamedTuple
from urllib.parse import urlparse, urlsplit

import defusedxml.ElementTree as safe_ET
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import backup_store, dns_inventory, ha_sync_service, opnsense_client
from app.services import network_kinds_dns_settings as dns_settings
from app.services.network_kinds_core import flatten, memoized, risk
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError

# Only these fields can be sent; anything else is rejected, never forwarded.
FIELDS: dict[str, set[str]] = {
    "dns_host": {"enabled", "hostname", "domain", "rr", "server", "mx", "mxprio", "addptr", "ttl", "txtdata", "description"},
    # Plain forwards (type "forward") and DNS over TLS (type "dot") are two kinds on the same Unbound node: the kind decides the type,
    # so the form has no `type` field (a posted type is overwritten by the firewall anyway, F-DNS-1), and `verify` (the name expected in
    # the server's certificate) only exists for DoT.
    "dns_forward": {"enabled", "domain", "server", "port", "forward_tcp_upstream", "forward_first", "description"},
    "dns_dot": {"enabled", "domain", "server", "port", "verify", "forward_tcp_upstream", "forward_first", "description"},
    # P2-16: a host alias is one more name for a host override: `host` is the UUID of that override (a select on the firewall's form).
    "dns_host_alias": {"enabled", "host", "hostname", "domain", "description"},
    # P2-16: an access list of Unbound: who may ask. `networks` is a comma separated list of networks (CIDR).
    "dns_acl": {"enabled", "name", "action", "networks", "description"},
    # P2-16: dnsmasq forwards one domain to one resolver (Dnsmasq.xml domainoverrides.domainoverride). 1.46 S2: `ipset` (the firewall alias that collects the addresses
    # clients resolve for the domain; the uuid of an alias of type "external").
    "dnsmasq_domain": {"domain", "ip", "port", "srcip", "descr", "ipset"},
    # Settings objects (P2-05, see network_kinds_core.SINGLETON_KINDS), whitelist = the dotted paths that may be sent. NEVER in them: the core switches
    # (`enabled`, `port`, `active_interface`, `outgoing_interface` of Unbound; `enable`, `port`, `dns_port`, `interface` of dnsmasq): the highest risk of
    # a DNS outage and no proven need (plan 1.44 Phase 2, P9). Live L-B1: a partial subtree keeps every field it does not name.
    # P2-18: one policy of the DNS blocklists (Unbound.xml dnsbl.blocklist). `lists` are URLs (they can carry a token), `allowlists`/`blocklists`/`wildcards`
    # are domains, all comma separated text; `type` the ids of the predefined lists. `source_nets` empty = every client. `description` is required.
    "dns_dnsbl": {"enabled", "type", "lists", "allowlists", "blocklists", "wildcards", "source_nets", "address", "nxdomain", "cache_ttl", "description"},
    "unbound_settings": {
        "general.dnssec", "general.regdhcp", "general.regdhcpstatic", "general.regdhcpdomain",
        "advanced.hideidentity", "advanced.hideversion", "advanced.prefetch", "advanced.prefetchkey", "advanced.dnssecstripped",
        "advanced.privateaddress", "advanced.privatedomain", "advanced.insecuredomain", "advanced.logqueries", "advanced.logreplies",
        "acls.default_action", "forwarding.enabled",
        # 1.46 S1: the other 40 (11 general, 29 advanced), see network_kinds_dns_settings. Still NOT in it: the four core switches.
        *dns_settings.UNBOUND_FIELDS,
    },
    # The scalars of dnsmasq sit directly under the root (no section), so their "path" is the name; only `dhcp.*` is a section.
    "dnsmasq_settings": {
        "domain_needed", "no_private_reverse", "strict_order", "dnssec", "regdhcp", "regdhcpstatic", "regdhcpdomain",
        "dhcp.domain", "dhcp.authoritative", "dhcp.fqdn",
        # 1.46 S2: 22 more, see network_kinds_dns_settings. Still NOT in it: `enable`, `port`, `dns_port`, `interface`, `dhcp.no_interface`.
        *dns_settings.DNSMASQ_FIELDS,
    },
}
SECRET_FIELDS: dict[str, set[str]] = {}
# Section of HostNetwork that must be readable for the kind to be managed on this firewall.
SECTION = {"dns_host": "dns_hosts"}
# Columns the generic object lists show (the firewall's own field names). Lists never carry fields outside FIELDS.
OBJECT_COLUMNS: dict[str, list[str]] = {
    "dns_forward": ["enabled", "domain", "server", "port", "description"],
    "dns_dot": ["enabled", "domain", "server", "port", "verify", "description"],
    "dns_host_alias": ["hostname", "domain", "target", "enabled", "description"],
    "dns_acl": ["name", "action", "networks", "enabled", "description"],
    "dnsmasq_domain": ["domain", "ip", "port", "srcip", "descr"],
    # P2-18: never the lists themselves (URLs, domains): the generic list shows what a person needs to pick the policy to edit
    "dns_dnsbl": ["enabled", "description", "type", "source_nets"],
}
# A column whose value the firewall's row carries under another key: the alias row has the UUID of its host override in `host` and the NAME of that
# override in `%host`; the list shows the name.
COLUMN_SOURCE: dict[tuple[str, str], str] = {("dns_host_alias", "target"): "%host"}
# Fields that must be plain digits. The model's range is NOT known (unchecked, plan 1.44 WP-04), so only "digits" is enforced, no bounds.
DIGITS_ONLY = {("dns_host", "ttl"), ("dnsmasq_domain", "port"), ("dns_dnsbl", "cache_ttl")}
# Fields that hold a LIST (comma separated text here, a set on the firewall): read back in the firewall's order, so a change is verified by the
# entries, not by their sequence.
LIST_FIELDS = {("dns_acl", "networks"), ("unbound_settings", "advanced.privateaddress"), ("unbound_settings", "advanced.privatedomain"),
               ("unbound_settings", "advanced.insecuredomain"),
               # 1.46 S2: the extra names of a dnsmasq host (CNAME and alias records), read back in the firewall's own order
               *dns_settings.NAME_LIST_FIELDS,
               # P2-20: the own options of a Kea subnet or reservation (a comma separated list of option ids; a migration batch sets several at once)
               ("kea_subnet", "option"), ("kea_reservation", "option"),
               # 1.46 V4: the two list fields of a dnsmasq range (static; the RA modes), read back in the firewall's own order
               ("dhcp_range", "mode"), ("dhcp_range", "ra_mode"),
               *(("dns_dnsbl", f) for f in ("type", "lists", "allowlists", "blocklists", "wildcards", "source_nets"))}
# P2-18: the lists of a blocklist policy are longer than the 4000 characters of the other list fields: 200 entries of up to MAX_URL / MAX_DOMAIN characters.
FIELD_CHARS: dict[tuple[str, str], int] = {("dns_dnsbl", f): 52000 for f in ("lists", "allowlists", "blocklists", "wildcards")}
# Fields whose value must never be audited, logged or shown in clear: the URL of a blocklist can carry a token (a private list, `?key=...`). Reading it
# for the person who edits the policy is another matter (``network_change_service.item``, needs ``hosts.prepare``). What replaces the value everywhere
# else is ``summary`` / ``change_texts``: how many entries, and for URLs the HOSTS only.
SENSITIVE_FIELDS: dict[str, set[str]] = {"dns_dnsbl": {"lists"}}
# The fields that are shown as a summary (not entry by entry) in the preview and the audit log: the sensitive ones and the other long lists of the policy.
SUMMARY_FIELDS: dict[str, set[str]] = {"dns_dnsbl": {"lists", "allowlists", "blocklists", "wildcards"}}
# Unbound's own data: the host overrides and the forwarding servers. OPNexus finds a firewall that is entered by NAME through DNS, and
# on many networks that DNS is the Unbound of this very firewall (R12b-3, docs/DESIGN-MANAGEMENT-GUARD.md G11).
UNBOUND_KINDS = {"dns_host", "dns_forward", "dns_dot", "dns_host_alias", "dns_acl", "unbound_settings", "dns_dnsbl"}
# The DNS side of dnsmasq: its data is synchronised with the dnsmasq item of the HA sync (a warning on the receiver, like the DHCP kinds of dnsmasq).
DNSMASQ_DNS_KINDS = {"dnsmasq_domain", "dnsmasq_settings"}
DNS_KINDS = UNBOUND_KINDS | DNSMASQ_DNS_KINDS
# A dnsmasq DHCP host is a DNS name too (when dnsmasq answers DNS): only its name is checked here (hostname_dns), the rest is the DHCP module's.
NAME_ONLY_KINDS = {"dhcp_host"}
# The `type` the firewall must hold for each of the two kinds that share Unbound's forward/DoT node (see FIELDS).
FORWARD_TYPES = {"dns_forward": "forward", "dns_dot": "dot"}


def ensure_forward_type(kind: str, node: dict) -> None:
    """404 when the row is of the other type (a DoT row named by a forward kind or the reverse): ``setForward`` would overwrite
    the type of a DoT row with "forward" (and ``setDot`` the reverse), so the row must not be touched through the wrong kind.
    A node without a `type` (an answer that does not know DoT) cannot be a DoT row and passes."""
    wanted = FORWARD_TYPES.get(kind)
    actual = flatten(kind, node).get("type") if wanted else None
    if wanted and actual and actual != wanted:
        raise api_error(404, ErrorCode.NETWORK_ITEM_NOT_FOUND)


def base_url_hostname(host: OpnsenseHost) -> str | None:
    """The name OPNexus reaches this firewall by, or None when the address in ``base_url`` is an IP address (or unreadable)."""
    try:
        name = urlparse(host.base_url or "").hostname
    except ValueError:
        return None
    if not name:
        return None
    try:
        ipaddress.ip_address(name)
        return None
    except ValueError:
        return name


@memoized
async def _unbound_apply_right(host: OpnsenseHost) -> bool | None:
    """Whether the API user may apply Unbound (F-DNS-2): True, False (the firewall answers 403) or None (cannot tell: an older
    version without the call, no answer). Only a clear refusal blocks; everything else leaves the normal error path as it was."""
    try:
        await opnsense_client.unbound_service_status(host)
    except OpnsenseForbiddenError:
        return False
    except OpnsenseAPIError:
        return None
    return True


# The kinds after which Unbound is asked whether it still RUNS: a wrong access list or setting can make it fail to start with the new configuration.
RUNNING_CHECK_KINDS = {"dns_acl", "unbound_settings", "dns_dnsbl"}
# A kind whose apply is a download: Unbound may be restarted while the lists load, so a "stopped" answer right after the call is asked again
# (attempts, seconds between them) before it is believed. P2-18.
RUNNING_RETRY: dict[str, tuple[int, float]] = {"dns_dnsbl": (4, 3.0)}


async def unbound_running(host: OpnsenseHost) -> bool | None:
    """Whether Unbound runs now (``unbound/service/status``): True, False, or None when the answer cannot be read (nothing is claimed then)."""
    try:
        data = await opnsense_client.unbound_service_status(host)
    except OpnsenseAPIError:
        return None
    status = str(data.get("status") or "").strip().lower() if isinstance(data, dict) else ""
    return status == "running" if status else None


async def _pause(seconds: float) -> None:
    await asyncio.sleep(seconds)


async def wait_until_running(host: OpnsenseHost, kind: str) -> None:
    """After an apply that downloads (``RUNNING_RETRY``): give Unbound the time to come back before it is asked whether it runs. Stops at the first
    answer that is not "stopped" (running, or unreadable: nothing is claimed then). Whatever the last answer is, the caller asks once more."""
    if kind not in RUNNING_RETRY:
        return
    attempts, pause = RUNNING_RETRY[kind]
    for attempt in range(attempts):
        if attempt:
            await _pause(pause)
        if await unbound_running(host) is not False:
            return


@memoized
async def _host_override_rows(host: OpnsenseHost) -> dict:
    """The host override list, read once per batch preview (P2-06: a delete row asks for its aliases, 100 rows would read the list 100 times)."""
    return await opnsense_client.search_dns_hosts(host)


async def _alias_count(host: OpnsenseHost, uuid: str) -> int | None:
    """How many alias names hang under the host override ``uuid`` (the ``_children`` of its row in ``search_host_override``;
    form taken from the OPNsense source, not yet confirmed live: plan 1.44 live step L2.3). None: the row or the list cannot be read."""
    try:
        data = await _host_override_rows(host)
    except OpnsenseAPIError:
        return None
    for row in (data.get("rows") if isinstance(data, dict) else None) or []:
        if isinstance(row, dict) and str(row.get("uuid")) == uuid:
            children = row.get("_children")
            return len([c for c in children if isinstance(c, dict)]) if isinstance(children, list) else 0
    return None


async def _aliases_of(host: OpnsenseHost, uuid: str | None) -> list[dict] | None:
    """The alias names under the host override ``uuid`` ({hostname, domain, enabled}); None when the row or the list cannot be read (judged strictly)."""
    if not uuid:
        return None
    try:
        data = await _host_override_rows(host)
    except OpnsenseAPIError:
        return None
    for override in dns_inventory.parse_overrides_search(data):
        if override.uuid == uuid:
            return [{"hostname": a.hostname, "domain": a.domain, "enabled": "1" if a.enabled else "0"} for a in override.aliases]
    return None


# ── validation ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────

ACL_ACTIONS = ("allow", "deny", "refuse", "allow_snoop", "deny_non_local", "refuse_non_local")
ALLOWING = frozenset({"allow", "allow_snoop"})
BLOCKING = frozenset({"deny", "refuse", "deny_non_local", "refuse_non_local"})
DEFAULT_ACTIONS = ("allow", "deny", "refuse")
MAX_LIST_ENTRIES = 200
# 0/1 switches of the settings kinds (a switch the firewall would read as "0" for anything else is refused here).
_BOOL_FIELDS = {
    "unbound_settings": {"general.dnssec", "general.regdhcp", "general.regdhcpstatic", "advanced.hideidentity", "advanced.hideversion", "advanced.prefetch",
                         "advanced.prefetchkey", "advanced.dnssecstripped", "advanced.logqueries", "advanced.logreplies", "forwarding.enabled"},
    "dnsmasq_settings": {"domain_needed", "no_private_reverse", "strict_order", "dnssec", "regdhcp", "regdhcpstatic", "dhcp.authoritative", "dhcp.fqdn"},
    "dns_host_alias": {"enabled"},
    "dns_acl": {"enabled"},
    "dns_dnsbl": {"enabled", "nxdomain"},
}
_DOMAIN_FIELDS = {"unbound_settings": {"general.regdhcpdomain"}, "dnsmasq_settings": {"regdhcpdomain", "dhcp.domain"}}
_DOMAIN_LIST_FIELDS = {"unbound_settings": {"advanced.privatedomain", "advanced.insecuredomain"}}
_NETWORK_LIST_FIELDS = {"unbound_settings": {"advanced.privateaddress"}, "dns_acl": {"networks"}}
_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
# A name made of DNS labels (at most 63 characters, no leading or trailing hyphen, no empty label); a wildcard only as the whole first label.
_DOMAIN = re.compile(rf"(?:\*\.)?{_LABEL}(?:\.{_LABEL})*")
MAX_DOMAIN = 253
_UUID_LIKE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def _invalid(field: str) -> Exception:
    return api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=field[:40])


def _entries(text: str) -> list[str]:
    return [part.strip() for part in re.split(r"[,\s]+", text or "") if part.strip()]


def _plain_domain(text: str) -> bool:
    return len(text) <= MAX_DOMAIN and _DOMAIN.fullmatch(text) is not None


def _blocklist_domain(text: str) -> bool:
    """A domain of a blocklist policy: a plain name with at least TWO labels. A single label (`com`, `arpa`, `lan`) is a whole top-level zone: as an entry
    (or the zone of a wildcard) it would block every name below it, the firewall's own and every client's (P2-18, M3)."""
    return _plain_domain(text) and "." in text.removeprefix("*.")


# ── blocklist policies (P2-18) ───────────────────────────────────────────────────────────────────────────────────────────────────
MAX_URL = 2000
_TYPE_ID = re.compile(r"[A-Za-z0-9_-]{1,40}")
_PLAIN_HOST = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")
# the fields of a policy that hold a comma separated list, and the entries they may hold
DNSBL_LIST_FIELDS = ("type", "lists", "allowlists", "blocklists", "wildcards", "source_nets")
NORMALISED_FIELDS = {("dns_dnsbl", f) for f in DNSBL_LIST_FIELDS} | dns_settings.NAME_LIST_FIELDS


def blocklist_url(text: str) -> bool:
    """A list URL: http or https, a host that is a DNS name or an IP address, a valid port, printable ASCII only (no blank, no control character, no
    backslash), at most MAX_URL characters. A user name and password in front of the host are allowed (a private list) and never shown anywhere."""
    if not 8 <= len(text) <= MAX_URL or re.fullmatch(r"[\x21-\x7e]+", text) is None or "\\" in text:
        return False
    try:
        parts = urlsplit(text)
        host, port = parts.hostname, parts.port
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not host or (port is not None and not 0 < port < 65536):
        return False
    if _PLAIN_HOST.fullmatch(host) is None and _ip_of(host) is None:
        return False
    if re.fullmatch(r"[0-9.]+", host) and _ip_of(host) is None:        # digits and dots are an address or nothing (999.1.1.1, 1.2.3)
        return False
    return len(host) <= MAX_DOMAIN


def normalise_list(kind: str, key: str, text: str) -> str:
    """The list fields of a blocklist policy are sent as entries joined by one comma, nothing around them (the firewall takes the text as it is): a blank
    after a comma, or a blank instead of a comma, is what a person types. A URL or a domain has no blank, so nothing is lost."""
    return ",".join(_entries(text)) if (kind, key) in NORMALISED_FIELDS else text


def _validate_dnsbl(sent: dict) -> None:
    """The fields of a policy that are sent: every entry of a list must be what the list holds, none twice, at most MAX_LIST_ENTRIES of them."""
    checks = {"lists": blocklist_url, "type": lambda item: _TYPE_ID.fullmatch(item) is not None, "source_nets": lambda item: _net(item) is not None}
    for name in DNSBL_LIST_FIELDS:
        if name not in sent:
            continue
        items = _entries(sent[name])
        if len(items) > MAX_LIST_ENTRIES or not all(checks.get(name, _blocklist_domain)(item) for item in items):
            raise _invalid(name)
        keys = [item if name == "lists" else item.lower() for item in items]      # a URL's path is case sensitive, a name is not
        if len(set(keys)) != len(keys):
            raise _invalid(name)
    if sent.get("address") and ("/" in sent["address"] or _ip_of(sent["address"]) is None):
        raise _invalid("address")
    if "cache_ttl" in sent and len(sent["cache_ttl"]) > 9:
        raise _invalid("cache_ttl")


def require_fields(kind: str, action: str, after: dict) -> None:
    """422 for what the firewall would refuse for a missing value: a blocklist policy has a description (the state AFTER the change counts, so an edit
    that empties it is refused too)."""
    if kind == "dns_dnsbl" and action in ("add", "set") and not (after.get("description") or "").strip():
        raise _invalid("description")


def validate_dns(kind: str, sent: dict) -> None:
    """The shape of what a person sends for the kinds of this module, as a 422 naming the field (before any read of the firewall that depends on it).
    Only the fields that are SENT are looked at: an edit of a description does not fail on a value the firewall already holds. Rules:
      switches 0 or 1; `acls.default_action` allow/deny/refuse; a dns_acl `action` one of ACL_ACTIONS; networks (ACL, private addresses) readable as networks, at most MAX_LIST_ENTRIES;
      domain fields and domain lists plain names; the `host` of an alias a plain id (the firewall judges whether it exists, preview reads the list)."""
    dns_settings.validate(kind, sent)      # 1.46: the typed fields of the settings and of the dnsmasq objects (before the early return: `dhcp_range` is no DNS kind)
    if kind not in DNS_KINDS and kind not in NAME_ONLY_KINDS:
        return
    for name in sent:
        if name in _BOOL_FIELDS.get(kind, ()) and sent[name] not in ("0", "1"):
            raise _invalid(name)
        if name in _DOMAIN_FIELDS.get(kind, ()) and sent[name] and not _plain_domain(sent[name]):
            raise _invalid(name)
        if name in _DOMAIN_LIST_FIELDS.get(kind, ()):
            items = _entries(sent[name])
            if len(items) > MAX_LIST_ENTRIES or not all(_plain_domain(i) for i in items):
                raise _invalid(name)
        if kind == "unbound_settings" and name == "advanced.privateaddress" and not _entries(sent[name]):
            raise _invalid(name)       # the firewall refuses an empty list ("A value is required."): the dialog says so before it asks
        if name in _NETWORK_LIST_FIELDS.get(kind, ()):
            items = _entries(sent[name])
            if len(items) > MAX_LIST_ENTRIES or any(_net(i) is None for i in items):
                raise _invalid(name)
    if kind == "unbound_settings" and "acls.default_action" in sent and sent["acls.default_action"] not in DEFAULT_ACTIONS:
        raise _invalid("acls.default_action")
    if kind == "dns_acl" and "action" in sent and sent["action"] not in ACL_ACTIONS:
        raise _invalid("action")
    if kind == "dns_host_alias" and "host" in sent and not _UUID_LIKE.fullmatch(sent["host"]):
        raise _invalid("host")
    if kind == "dns_dnsbl":
        _validate_dnsbl(sent)


# ── names ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _norm(name: str) -> str:
    return (name or "").strip().lower().rstrip(".")


def _covers(zone: str, name: str) -> bool:
    """Whether ``name`` lies in ``zone`` (the zone itself or below it). An empty zone is every name: a forward without a domain takes all of them."""
    zone, name = _norm(zone).lstrip("."), _norm(name)
    return not zone or name == zone or name.endswith("." + zone)


def _local_data_hit(side: dict, name: str) -> bool:
    """A host override or alias side (hostname, domain, rr) that answers ``name`` with an address: the exact name, or a wildcard whose zone holds
    it. A switched-off entry or a record that is no address (MX, TXT) answers nothing for the lookup of the name."""
    if side.get("enabled", "1") == "0" or (side.get("rr") or "A").upper() not in ("A", "AAAA"):
        return False
    hostname, domain = _norm(side.get("hostname", "")), _norm(side.get("domain", ""))
    if hostname.startswith("*"):
        rest = hostname[1:].lstrip(".")
        return _covers(".".join(p for p in (rest, domain) if p), name)
    # a name without a dot ("fw1") is completed by the search domain of the firewall, which is not known here: the host label alone decides (the strict side)
    return ".".join(p for p in (hostname, domain) if p) == name or (not domain and hostname == name) or ("." not in name and hostname == name)


def _forward_hit(side: dict, name: str) -> bool:
    return side.get("enabled", "1") != "0" and _covers(side.get("domain", ""), name)


def _dhcp_host_hit(side: dict, name: str) -> bool:
    hostname, domain = _norm(side.get("host", "")), _norm(side.get("domain", ""))
    if not hostname:
        return False
    first, _, rest = name.partition(".")
    # an empty domain means dnsmasq's own default domain, which is not known here: the host label alone decides (the strict side)
    return hostname == first and (not domain or domain == rest)


# kind -> (does this side of the change answer the firewall's own name?)
_NAME_RULES = {
    "dns_host": _local_data_hit, "dns_host_alias": _local_data_hit, "dns_forward": _forward_hit, "dns_dot": _forward_hit,
    "dnsmasq_domain": _forward_hit, "dhcp_host": _dhcp_host_hit,
}
# The kinds whose effect on a name cannot be told from the fields (a different answering rule, a switch of the resolver): asking for a confirmation
# when the firewall is entered by name is all that can be done.
_UNCLEAR_KINDS = {"dns_acl", "unbound_settings", "dnsmasq_settings"}


def _alias_hit(aliases: list[dict] | None, before: dict, after: dict, name: str) -> bool:
    """True when one of the alias names of a host override answers ``name``: an alias gives the address and record type of its override, so a change of
    the override (address, type, off, delete) changes what the alias answers. ``aliases`` None = could not be read: the strict side, yes."""
    if aliases is None:
        return True
    for alias in aliases:
        for parent in (before, after):
            if parent:
                side = {**alias, "rr": parent.get("rr") or "A", "enabled": "0" if "0" in (alias["enabled"], str(parent.get("enabled", "1"))) else "1"}
                if _local_data_hit(side, _norm(name)):
                    return True
    return False


def name_hit(kind: str, before: dict, after: dict, name: str) -> bool:
    """True when the old or the new state of the object answers ``name`` (the name OPNexus reaches the firewall by)."""
    rule = _NAME_RULES.get(kind)
    return bool(rule) and any(side and rule(side, _norm(name)) for side in (before, after))


# ── access lists ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

class AclRule(NamedTuple):
    network: object            # ipaddress network
    action: str
    name: str = ""


def _net(text: str):
    try:
        return ipaddress.ip_network(text.strip().split("%")[0], strict=False)
    except ValueError:
        return None


def acl_rules(rows: list[dict]) -> list[AclRule]:
    """The rules of the ACL rows that are switched on: one per network that can be read."""
    out = []
    for row in rows:
        if str(row.get("enabled", "1")) != "1":
            continue
        for text in _entries(str(row.get("networks") or "")):
            network = _net(text)
            if network is not None:
                out.append(AclRule(network, str(row.get("action") or ""), str(row.get("name") or "")))
    return out


def effective_action(network, default: str, rules: list[AclRule]) -> str:
    """What Unbound does for a source in ``network``: the action of the most specific rule that contains it, else the default. Two rules of the
    same size that disagree: the blocking one counts (the stricter side). A rule smaller than ``network`` does not decide for the whole network
    (see ``newly_cut``)."""
    best: list[AclRule] = []
    for rule in rules:
        if rule.network.version == network.version and network.subnet_of(rule.network):
            if not best or rule.network.prefixlen > best[0].network.prefixlen:
                best = [rule]
            elif rule.network.prefixlen == best[0].network.prefixlen:
                best.append(rule)
    if not best:
        return default
    blocking = [r for r in best if r.action in BLOCKING]
    return (blocking or best)[0].action


MAX_RESIDUAL_PIECES = 2000            # a list with more pieces than this inside one network is judged on the strict side (it counts as having addresses of its own)


def _own_addresses(cell, smaller: list) -> bool:
    """Whether ``cell`` still has addresses that no network of ``smaller`` takes: a cell that other rules cover completely decides nothing for anybody."""
    pieces = [cell]
    for other in smaller:
        left = []
        for piece in pieces:
            if piece.subnet_of(other):
                continue                                   # covered completely
            left.extend(piece.address_exclude(other) if other.subnet_of(piece) else [piece])
        pieces = left
        if not pieces:
            return False
        if len(pieces) > MAX_RESIDUAL_PIECES:
            return True
    return True


def newly_cut(network, default_before: str, rules_before: list[AclRule], default_after: str, rules_after: list[AclRule]) -> bool:
    """Whether a change takes away the answers of Unbound from (a part of) a directly connected network. The answer of one address is the action of the
    most specific rule that contains it (else the default). The cells of the network are the network itself and every rule network inside it, before or
    after the change; the addresses of a cell are those that no smaller cell takes. A cut is a cell with addresses of its own that answered before
    (allowing) and does not after. That covers the whole network going from allowing to blocking, blocked parts that grow, and (G4 fix M-1) a network
    that was allowed only in part (an allow rule for a /26 inside a /24 that is blocked otherwise): taking that rule away cuts those clients."""
    inside = {r.network for r in (*rules_before, *rules_after)
              if r.network.version == network.version and r.network.prefixlen > network.prefixlen and r.network.subnet_of(network)}
    cells = [network, *sorted(inside, key=lambda n: (n.prefixlen, int(n.network_address)))]
    for n, cell in enumerate(cells):
        if effective_action(cell, default_before, rules_before) not in ALLOWING or effective_action(cell, default_after, rules_after) in ALLOWING:
            continue
        smaller = [other for other in cells[n + 1:] if other.subnet_of(cell)]
        if _own_addresses(cell, smaller):
            return True
    return False


DEFAULT_DNS_PORT = 53
LOOPBACK_NETWORKS = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))


def _is_static(type_text: str | None) -> bool | None:
    """Whether an address type of the interface list ("Static IPv4", "DHCP", "SLAAC") is a fixed address; None = not told."""
    return None if not type_text else type_text.strip().lower().startswith("static")


def connected_networks(net, active: list[str]) -> tuple[list, list[str]]:
    """The directly connected networks Unbound answers on, from the firewall's interface list: (networks, interfaces whose address is not fixed).
    Only assigned interfaces; when Unbound has a list of active interfaces, only those; no loopback, no link-local address. An address of a
    DHCP/dynamic interface is not judged (it can change): the interface is named in the second list instead."""
    found, dynamic = [], []
    for iface in net.interfaces:
        if not iface.identifier or not iface.enabled or iface.device.startswith("lo"):
            continue
        if active and iface.identifier not in active:
            continue
        for address in iface.addresses:
            try:
                interface = ipaddress.ip_interface(address.address.split("%")[0])
            except ValueError:
                continue
            fixed = _is_static(iface.ipv4_type if interface.version == 4 else iface.ipv6_type)
            if interface.ip.is_loopback or interface.ip.is_link_local:
                continue
            if fixed is False:
                if iface.identifier not in dynamic:
                    dynamic.append(iface.identifier)
                continue
            if interface.network not in found:
                found.append(interface.network)
    return found, dynamic


def _short(items: list[str], limit: int = 8) -> str:
    return ", ".join(items[:limit]) + (f" (+{len(items) - limit})" if len(items) > limit else "")


def _assess_acl(kind: str, action: str, before: dict, after: dict, context: dict, risks: list, warnings: list) -> None:
    """The protection of the access lists (plan 1.44 Phase 2, 6.3), for a change of an ACL or of the default action. Opus rules:
      1. for every directly connected network that Unbound answers on, compute the effective action before and after; a network that was
         answered (allow) and no longer does (deny, refuse, ..._non_local) or has more blocked parts inside it than before -> risk dns_acl_cuts_networks;
      2. OPNexus's own source address goes from not blocked to deny/refuse AND the firewall is entered by name -> risk dns_acl_cuts_opnexus;
      3. loopback (127.0.0.0/8, ::1) is judged on EXPLICIT rules only: the default action never counts for it (Unbound's standard), a rule that
         blocks it does (live L-C2 shows whether the firewall keeps resolving with it);
      4. interfaces without a fixed address are not judged: warning dns_acl_networks_not_evaluated;
      overlapping rules that disagree -> warning dns_acl_order. The state of the list could not be read -> risk dns_acl_state_unknown (strict side)."""
    state = context.get("acl_state")
    if state is None:
        risks.append(risk("dns_acl_state_unknown"))
        return
    rows, default_before = state["rows"], state["default"]
    default_after = after.get("acls.default_action", default_before) if kind == "unbound_settings" else default_before
    own_row = {"enabled": after.get("enabled", "1"), "action": after.get("action", ""), "networks": after.get("networks", ""), "name": after.get("name", "")}
    if kind == "dns_acl":
        uuid = context.get("uuid")
        rows_after = [r for r in rows if str(r.get("uuid")) != uuid]
        if action != "del":
            rows_after.append({**own_row, "uuid": uuid or "(new)"})
    else:
        rows_after = rows
    rules_before, rules_after = acl_rules(rows), acl_rules(rows_after)
    networks, dynamic = connected_networks(context["net"], state["active"]) if context.get("net") is not None else ([], [])
    cut = [str(n) for n in networks if newly_cut(n, default_before, rules_before, default_after, rules_after)]
    cut += [str(n) for n in LOOPBACK_NETWORKS if newly_cut(n, "allow", rules_before, "allow", rules_after)]
    if cut:
        risks.append(risk("dns_acl_cuts_networks", networks=_short(cut), count=len(cut)))
    own = context.get("own_address")
    if own is not None and context.get("base_url_hostname"):
        single = ipaddress.ip_network(f"{own}")
        was, now = effective_action(single, default_before, rules_before), effective_action(single, default_after, rules_after)
        if now in BLOCKING and was not in BLOCKING:
            risks.append(risk("dns_acl_cuts_opnexus", address=str(own)))
    if dynamic:
        warnings.append(risk("dns_acl_networks_not_evaluated", interfaces=", ".join(dynamic)))
    if kind == "dns_acl" and action != "del" and own_row["enabled"] == "1":
        mine = acl_rules([own_row])
        clash = sorted({o.name or "?" for o in acl_rules([r for r in rows if str(r.get("uuid")) != context.get("uuid")]) for m in mine
                        if o.network.version == m.network.version and (o.network.subnet_of(m.network) or m.network.subnet_of(o.network))
                        and (o.action in BLOCKING) != (m.action in BLOCKING)})
        if clash:
            warnings.append(risk("dns_acl_order", names=_short(clash, 5)))


# ── settings ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

# Address blocks that are private by definition: a range of the rebind protection inside them cannot drop an answer a public name could rightly give.
PRIVATE_BLOCKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128"))


# The ranges of the firewall's own default list that make up the rebind protection of a network: RFC 1918, shared address space, link-local, loopback, unique local.
# The documentation ranges and 0.0.0.0/8 of that list are not part of it. Taking one of these out (without another entry that still covers it) weakens the
# protection; the firewall itself only refuses an EMPTY list ("A value is required.", live LBC-5), so a short list like "0.0.0.0/8" is accepted.
PROTECTED_PRIVATE_RANGES = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "fc00::/8", "fd00::/8", "fe80::/10", "::1/128"))


def _covered(nets: list, wanted) -> bool:
    return any(n.version == wanted.version and wanted.subnet_of(n) for n in nets)


def _protection_lost(before: dict, after: dict) -> tuple[list[str], bool]:
    """(the protected ranges the old list covered and the new list does not, whether the new list covers none of them any more)."""
    old = [n for n in (_net(e) for e in _entries(before.get("advanced.privateaddress", ""))) if n is not None]
    new = [n for n in (_net(e) for e in _entries(after.get("advanced.privateaddress", ""))) if n is not None]
    lost = [str(r) for r in PROTECTED_PRIVATE_RANGES if _covered(old, r) and not _covered(new, r)]
    return lost, not any(_covered(new, r) for r in PROTECTED_PRIVATE_RANGES)


def _public_ranges(before: dict, after: dict) -> list[str]:
    """The ranges ADDED to the rebind protection that are not inside the private blocks (0.0.0.0/0, ::/0, a /7 around 10/8, a public network): such a
    range makes Unbound drop every answer that names an address in it, which breaks the resolution of everything that lives there."""
    old = {str(n) for n in (_net(e) for e in _entries(before.get("advanced.privateaddress", ""))) if n is not None}
    out = []
    for entry in _entries(after.get("advanced.privateaddress", "")):
        network = _net(entry)
        if network is None or str(network) in old:
            continue
        if not any(network.version == b.version and network.subnet_of(b) for b in PRIVATE_BLOCKS):
            out.append(str(network))
    return out


def _added_domains(before: dict, after: dict, key: str) -> list[str]:
    """The domains of a list setting that are new (not in the old list), as written, without case and trailing dot."""
    if key not in after:
        return []
    old = {_norm(e) for e in _entries(before.get(key, ""))}
    return [e for e in dict.fromkeys(_norm(e) for e in _entries(after[key])) if e and e not in old]


def _assess_unbound_settings(before: dict, after: dict, context: dict, warnings: list, risks: list) -> None:
    """The rules of the Unbound settings (plan 1.44 Phase 2, P2-17): what one switch can break, named before it is applied."""
    def turned_on(key: str) -> bool:
        return after.get(key) == "1" and before.get(key) != "1"
    lost, none_left = _protection_lost(before, after) if "advanced.privateaddress" in after else ([], False)
    if lost and none_left:
        # not one private range is covered any more (an empty list is refused by the firewall, so this is a list like "0.0.0.0/8"): an answer from outside
        # that names an address inside the network is no longer dropped (DNS rebinding)
        risks.append(risk("dns_rebind_off"))
    elif lost:
        risks.append(risk("dns_rebind_weakened", ranges=_short(lost, 5), count=len(lost)))
    public = _public_ranges(before, after)
    if public:
        risks.append(risk("dns_private_range_public", ranges=_short(public, 5), count=len(public)))
    if turned_on("general.dnssec"):
        # DNSSEC with every name sent to one upstream (the system forwarding, or a forward/DoT row without a domain): if that upstream strips the
        # signatures, every name fails (SERVFAIL). A list of forwards that cannot be read counts as "yes" (the strict side).
        if after.get("forwarding.enabled") == "1" or context.get("forward_all") is not False:
            risks.append(risk("dns_dnssec_forwarding"))
        else:
            warnings.append(risk("dns_dnssec_upstream"))
    exempt = _added_domains(before, after, "advanced.privatedomain")
    if exempt:
        # a domain in this list may answer with private addresses: the rebind protection no longer applies to it (G4 fix, review A L-4)
        risks.append(risk("dns_rebind_exempt_domains", domains=_short(exempt, 5), count=len(exempt)))
    unsigned = _added_domains(before, after, "advanced.insecuredomain")
    if unsigned:
        risks.append(risk("dns_dnssec_exempt_domains", domains=_short(unsigned, 5), count=len(unsigned)))      # DNSSEC is not checked for them any more
    weakened = [key for key in ("general.dnssec", "advanced.dnssecstripped") if before.get(key) == "1" and after.get(key) == "0"]
    if weakened:
        risks.append(risk("dns_dnssec_weakened", settings=", ".join(weakened)))
    if turned_on("advanced.logqueries") or turned_on("advanced.logreplies"):
        warnings.append(risk("dns_query_logging_privacy"))
    if "forwarding.enabled" in after and after.get("forwarding.enabled") != before.get("forwarding.enabled"):
        # with the system name servers as the upstream, the resolution depends on what the firewall itself is told by DHCP/PPP/its setup
        risks.append(risk("dns_forwarding_switch"))
    if "general.regdhcpstatic" in after and after.get("general.regdhcpstatic") != before.get("general.regdhcpstatic"):
        warnings.append(risk("dns_regdhcpstatic_applied"))
    if any(value != before.get(key) for key, value in after.items()):
        warnings.append(risk("dns_unbound_settings_restart"))      # live 1.44 (LD-5): nothing to change = no apply = no restart to announce


def _assess_dnsmasq_domain(action: str, before: dict, after: dict, context: dict, warnings: list) -> None:
    """A domain override of dnsmasq: hints that need nothing but the firewall's own lists (the change-time form of the plan's two consistency hints)."""
    if action == "del":
        return
    own = context.get("own_addresses") or set()
    target = _ip_of(after.get("ip", ""))
    if target is not None and target in own and (after.get("port") or "53") == "53":
        # dnsmasq asks itself (or Unbound on its own port 53, which may ask dnsmasq again)
        warnings.append(risk("dns_dnsmasq_domain_loop", address=str(target)))
    domain = _norm(after.get("domain", ""))
    shadowed = sorted({n for n in context.get("unbound_names") or [] if domain and _covers(domain, n)})
    if shadowed:
        warnings.append(risk("dns_dnsmasq_domain_shadowed", count=len(shadowed), names=_short(shadowed, 3)))


def _ip_of(text: str):
    try:
        return ipaddress.ip_address((text or "").strip().split("%")[0])
    except ValueError:
        return None


# ── blocklist policies: what is shown, what is judged (P2-18) ────────────────────────────────────────────────────────────────────

def _url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "?")[:80]
    except ValueError:
        return "?"


def _shown(field: str, items: list[str]) -> list[str]:
    """The entries as they may be shown: the HOST of a list URL (never the path, the query or a user name), a domain as it is."""
    return [_url_host(i) if field == "lists" else i for i in items]


def _hosts_text(names: list[str], limit: int = 5) -> str:
    unique = sorted(set(names))
    return ", ".join(unique[:limit]) + (", ..." if len(unique) > limit else "")


def summary(field: str, text: str | None) -> str | None:
    """What replaces the value of a summary field in the audit log: the number of entries and, for list URLs, their hosts. None for no entry."""
    items = _entries(text or "")
    if not items:
        return None
    return f"{len(items)}: {_hosts_text(_shown(field, items))}" if field == "lists" else str(len(items))


def change_texts(field: str, old: str | None, new: str | None) -> tuple[str | None, str | None]:
    """(before, after) of a summary field for the preview: the number of entries before (``summary``), and the number after with what was added or removed
    (names; for list URLs the hosts)."""
    before, after = _entries(old or ""), _entries(new or "")
    added, removed = [i for i in after if i not in before], [i for i in before if i not in after]
    detail = [f"+{h}" for h in sorted(set(_shown(field, added)))] + [f"-{h}" for h in sorted(set(_shown(field, removed)))]
    shown = ", ".join(detail[:5]) + (", ..." if len(detail) > 5 else "")
    return (summary(field, old),
            (f"{len(after)} (+{len(added)} -{len(removed)}: {shown})" if detail else str(len(after))) if after else None)


def present(kind: str, field: str, old: str | None, new: str | None) -> tuple[str | None, str | None]:
    """The (before, after) of one row of the preview: the values themselves, except for the summary fields of the kind."""
    if field in SUMMARY_FIELDS.get(kind, ()):
        return change_texts(field, old, new)
    return old, new


def audit_view(kind: str, values: dict | None) -> dict | None:
    """``values`` as the audit log may hold them: the summary fields reduced to ``summary``."""
    if values is None or kind not in SUMMARY_FIELDS:
        return values
    return {k: (summary(k, v) or "") if k in SUMMARY_FIELDS[kind] and isinstance(v, str) else v for k, v in values.items()}


# A URL in a message: `https://`, the escaped `https:\/\/` of a PHP answer, and then EVERYTHING up to a blank or a quotation mark or an angle bracket. A list URL may
# itself hold `; ) ]` (blocklist_url allows them), so those do not end it: over-redacting the text after it is the safe side.
_URL_IN_TEXT = re.compile(r"https?:(?:\\*/){2}[^\s\"'<>]*", re.IGNORECASE)


def _masked(url: str) -> str:
    plain = url.replace("\\/", "/").replace("\\", "")
    return f"{plain.split(':', 1)[0].lower()}://{_url_host(plain)}/..."


def sensitive_values(kind: str, *states: dict | None) -> list[str]:
    """The entries of the sensitive fields of a kind in the given states (what is sent, what the firewall held before): the values ``redact_message`` knows."""
    out: list[str] = []
    for state in states:
        for field in SENSITIVE_FIELDS.get(kind, ()):
            out += _entries((state or {}).get(field, ""))
    return out


def _spellings(value: str) -> set[str]:
    """A value as an answer may spell it: plain, with the slashes escaped as PHP's json_encode does, as a JSON string body, and both."""
    escaped = json.dumps(value)[1:-1]
    return {value, value.replace("/", "\\/"), escaped, escaped.replace("/", "\\/")}


def redact_message(kind: str, text: str, known: list[str] | tuple = ()) -> str:
    """A message of the firewall or of a failed call, for the audit log and the error: the values we know are secret (the entries that were sent and
    the ones the policy held before) are cut down first, in every spelling an answer may use; then every other URL in it too, to ``scheme://host/...``
    (the firewall may echo a list URL in a refusal). Other kinds: unchanged."""
    if kind not in SENSITIVE_FIELDS:
        return text
    text = text or ""
    for value in sorted({v for v in known if v}, key=len, reverse=True):
        for form in sorted(_spellings(value), key=len, reverse=True):
            text = text.replace(form, _masked(value) if "://" in value else "...")
    return _URL_IN_TEXT.sub(lambda m: _masked(m.group(0)), text)


class _Known(NamedTuple):
    name: str
    bound: bool        # only OPNexus's own lookup of the firewall's name concerns it (the name in `base_url`), not the clients of the networks
    local: bool = False     # only the firewall's OWN lookups concern it (127.0.0.1): its own name, the hosts it downloads lists from; not the clients


DNSBL_NAME_FIELDS = frozenset({"enabled", "allowlists", "blocklists", "wildcards", "source_nets"})     # the fields that decide which of the known names a policy blocks


def _zone(entry: str) -> str:
    return _norm(entry).removeprefix("*.")


def _scope(state: dict) -> tuple | None:
    """Whom a policy applies to: None = every client (``source_nets`` empty), else the networks it names. An entry that cannot be read could be any network:
    the policy then counts as reaching everybody (the strict side), it is never narrowed by what we cannot read."""
    entries = _entries(state.get("source_nets", ""))
    nets = [_net(e) for e in entries]
    return None if not entries or any(n is None for n in nets) else tuple(nets)


def _scope_wider(after: tuple | None, before: tuple | None) -> bool:
    """Whether ``after`` reaches clients that ``before`` did not."""
    if before is None:
        return False
    if after is None:
        return True
    return any(not any(a.version == b.version and a.subnet_of(b) for b in before) for a in after)


_LOOPBACK = ipaddress.ip_address("127.0.0.1")


def dnsbl_hits(state: dict, known: list[_Known], own) -> dict[str, tuple | None]:
    """The known names that a policy blocks: {name: whom} (None = every client). Own domains (``blocklists``) and wildcard domains count with every
    name below them (the strict side: whether a plain entry also blocks the names below it is not known); an allowlist entry rescues a name only when
    it is that name. A policy that is switched off (or no policy: an empty state) blocks nothing. A name that only matters for OPNexus's own lookup
    (the firewall's name) is hit when the policy reaches OPNexus's address, or when that address is not known. What the downloaded lists hold is not
    known to OPNexus and not judged here."""
    if not state or state.get("enabled", "1") == "0":
        return {}
    zones = [z for z in (_zone(e) for e in (*_entries(state.get("blocklists", "")), *_entries(state.get("wildcards", "")))) if z]
    allowed = {_zone(e) for e in _entries(state.get("allowlists", ""))}
    scope = _scope(state)
    out: dict[str, tuple | None] = {}
    for item in known:
        name = _zone(item.name)
        if name in allowed or not any(_covers(z, name) or (item.name.startswith("*.") and _covers(name, z)) for z in zones):
            continue
        if item.local:
            if scope is not None and not any(_LOOPBACK.version == n.version and _LOOPBACK in n for n in scope):
                continue            # the policy is limited to client networks that do not include the firewall itself
            out[item.name] = None
        elif item.bound:
            if scope is not None and own is not None and not any(own.version == n.version and own in n for n in scope):
                continue
            out[item.name] = None
        else:
            out[item.name] = scope
    return out


def _local_host(name: str) -> bool:
    """A list host that is the firewall itself or a private network: `localhost`, an address of a loopback, private, link-local or unspecified range."""
    if name.lower() in ("localhost", "localhost.localdomain") or name.lower().endswith(".localhost"):
        return True
    address = _ip_of(name.strip("[]"))
    return address is not None and address.is_private       # Python's "private" holds loopback, link-local and unspecified addresses too


def _list_hosts(*states: dict) -> list[_Known]:
    """The hosts the policy downloads its lists from: the firewall needs them itself (its own lookups), so a blocked list host breaks the next download."""
    names = {_norm(_url_host(u)) for state in states for u in _entries((state or {}).get("lists", ""))}
    return [_Known(n, False, True) for n in sorted(names) if n and n != "?" and _ip_of(n.strip("[]")) is None]


def _assess_dnsbl(action: str, before: dict, after: dict, context: dict, risks: list, warnings: list) -> None:
    """The rules of a blocklist policy (plan 1.44 Phase 2, P2-18):
      risk dns_dnsbl_hits_known_name: the policy, as it is after the change, blocks a name the firewall itself relies on (the name OPNexus reaches it
        by, a host override, an alias name) that it did not block before OR for more clients than before (a scope that grew is a new cut, an
        "already blocked" name does not hide it);
      risk dns_dnsbl_names_unknown: the names could not be read (judged strictly) while the policy blocks own domains;
      warning dns_dnsbl_download (only when the policy names list addresses): applying downloads the lists of all active policies (minutes, Unbound can pause);
        it also says that what the lists contain is not known to OPNexus;
      warning dns_dnsbl_all_clients: no client network means every client."""
    on = action != "del" and after.get("enabled", "1") != "0"
    changed = {k for k in set(before) | set(after) if before.get(k) != after.get(k)}
    if on and "dnsbl_names" in context:
        known, own = context["dnsbl_names"], context.get("own_address")
        if known is None:
            if _entries(after.get("blocklists", "")) or _entries(after.get("wildcards", "")):
                risks.append(risk("dns_dnsbl_names_unknown"))
        else:
            known = [*known, *_list_hosts(before, after)]
            old, now = dnsbl_hits(before, known, own), dnsbl_hits(after, known, own)
            fresh = sorted(n for n, scope in now.items() if n not in old or _scope_wider(scope, old[n]))
            if fresh:
                risks.append(risk("dns_dnsbl_hits_known_name", names=_short(fresh, 5), count=len(fresh)))
    urls = _entries(after.get("lists", "")) if action != "del" else []
    if urls:      # a policy without list addresses (and a delete) downloads nothing of its own: no warning with "0 lists" (LBC-10)
        warnings.append(risk("dns_dnsbl_download", count=len(urls), hosts=_hosts_text([_url_host(u) for u in urls])))
    plain = sorted({_url_host(u) for u in urls if u.lower().startswith("http://")})
    if plain:
        warnings.append(risk("dns_dnsbl_plain_http", count=len(plain), hosts=_hosts_text(plain)))
    local = sorted({h for h in (_url_host(u) for u in urls) if _local_host(h)})
    if local:
        warnings.append(risk("dns_dnsbl_private_list_host", count=len(local), hosts=_hosts_text(local)))
    if on and not _entries(after.get("source_nets", "")) and (action == "add" or changed & {"enabled", "source_nets"}):
        warnings.append(risk("dns_dnsbl_all_clients"))


# ── reads ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@memoized
async def _acl_state(host: OpnsenseHost) -> dict | None:
    """The access list as the firewall holds it NOW: {"default", "rows" (uuid, enabled, name, action, networks), "active" (interfaces Unbound answers
    on; empty = all)}. None when it cannot be read: the change is then judged on the strict side."""
    try:
        rows = await opnsense_client.search_network_objects(host, "dns_acl")
        settings = flatten("unbound_settings", await opnsense_client.get_settings_item(host, "unbound_settings", ("acls.default_action", "general.active_interface")))
    except OpnsenseAPIError:
        return None
    default = settings.get("acls.default_action") or ""
    if default not in DEFAULT_ACTIONS:
        return None
    return {"default": default, "active": [i for i in (settings.get("general.active_interface") or "").split(",") if i],
            "rows": [{"uuid": str(r.get("uuid", "")), "enabled": str(r.get("enabled", "1")), "name": str(r.get("name") or ""),
                      "action": str(r.get("action") or ""), "networks": str(r.get("networks") or "")} for r in rows]}


def _forward_all(net) -> bool | None:
    """Whether a switched-on forward or DNS-over-TLS row has no domain, so that it takes every name (then DNSSEC depends on that one upstream). Read from the
    inventory the change is judged against. None: that part of the inventory could not be read."""
    if net is None or "dns_forwards" in net.unavailable:
        return None
    return any(f.enabled and not f.domain.strip() for f in net.dns_forwards)


@memoized
async def _own_address(host: OpnsenseHost):
    """The address this firewall sees OPNexus come from, or None when that cannot be told (then no judgement about it, only the strict risks)."""
    try:
        text = await opnsense_client.own_source_address(host)
    except OpnsenseAPIError:
        return None
    return _ip_of(text) if text else None


@memoized
async def _dnsmasq_answers_dns(host: OpnsenseHost) -> bool | None:
    """Whether dnsmasq answers DNS queries on port 53 of this firewall (then its names matter for the name OPNexus reaches it by): True, False, or
    None when it cannot be read (judged as True: the strict side)."""
    try:
        dnsmasq = dns_inventory.parse_dnsmasq(await opnsense_client.dnsmasq_settings(host))
    except (OpnsenseAPIError, ValueError):
        return None
    return dnsmasq.enabled and dnsmasq.port in (None, DEFAULT_DNS_PORT)      # an empty port is the default 53 in OPNsense; 0 switches DNS off


def _own_names(host: OpnsenseHost) -> list[_Known]:
    """The firewall's own host name and domain, from its newest stored configuration (nothing is asked of the firewall). Best effort: no copy, or one that
    cannot be read, gives nothing (the name in ``base_url`` and the host overrides are judged anyway)."""
    host_id = getattr(host, "id", None)
    if host_id is None:
        return []
    try:
        snapshots = backup_store.list_snapshots(host_id)
        raw = backup_store.read_snapshot(host_id, snapshots[0]["id"]) if snapshots else None
        root = safe_ET.fromstring(raw) if raw else None
    except Exception:       # noqa: BLE001 - best effort: whatever goes wrong, there is no name to add
        return []
    if root is None:
        return []
    name, domain = _norm(root.findtext("./system/hostname") or ""), _norm(root.findtext("./system/domain") or "")
    out = [_Known(f"{name}.{domain}", False, True)] if name and domain else []
    if domain and "." in domain:
        out.append(_Known(domain, False, True))
    return out


async def _other_list_hosts(host: OpnsenseHost) -> list[_Known]:
    """The hosts the OTHER policies download from (rows of the policy list): best effort, a list that cannot be read adds nothing."""
    try:
        rows = await opnsense_client.search_network_objects(host, "dns_dnsbl")
    except OpnsenseAPIError:
        return []
    return _list_hosts(*({"lists": str(r.get("lists") or "")} for r in rows if isinstance(r, dict) and str(r.get("enabled", "1")) != "0"))


async def _dnsbl_known_names(host: OpnsenseHost, net) -> list[_Known] | None:
    """The names this firewall answers itself and relies on: the name OPNexus reaches it by, every switched-on host override and every alias name below
    one (read from the override list the flow already reads), the domains of the forwards and DNS over TLS rows, the firewall's own name and domain, and
    the hosts the policies download their lists from. None when a list that must be read cannot be (the overrides, the forwards: ``net``) or does not
    look like one: a guard that cannot see is not a guard that says "nothing"."""
    try:
        data = await _host_override_rows(host)
    except OpnsenseAPIError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("rows"), list):
        return None
    if net is None or "dns_forwards" in net.unavailable:
        return None
    known = [_Known(_norm(name), True)] if (name := base_url_hostname(host)) else []
    known += [_Known(_norm(f.domain), False) for f in net.dns_forwards if f.enabled and _norm(f.domain) and "." in _norm(f.domain)]
    known += _own_names(host) + await _other_list_hosts(host)
    for override in dns_inventory.parse_overrides_search(data):
        if not override.enabled:
            continue
        known.append(_Known(_norm(dns_inventory.fqdn(override.hostname, override.domain)), False))
        known += [_Known(_norm(dns_inventory.fqdn(a.hostname, a.domain)), False) for a in override.aliases if a.enabled]
    return known


async def dns_context(db: AsyncSession, host: OpnsenseHost, kind: str, action: str, uuid: str | None, fields: dict, net=None) -> dict:
    """The reads ``assess_dns`` needs, for a kind of this module (an empty dict for any other kind). Keys: ``base_url_hostname`` (the name
    OPNexus uses for this firewall, or None), ``alias_count`` (delete of a host override), ``apply_right`` (F-DNS-2, Unbound kinds), ``ha_sync``
    (the firewall's role in the config sync of Unbound or dnsmasq), ``dnsmasq_dns`` (dnsmasq kinds, only for a firewall entered by name: does it answer DNS on port 53),
    ``acl_state``/``own_address``/``net`` (access lists), ``own_addresses``/``unbound_names`` (domain overrides of dnsmasq). ``net`` is the
    inventory the change is judged against (the flow's own read)."""
    if kind in NAME_ONLY_KINDS:
        name = base_url_hostname(host)
        # `uuid` and `net` (1.46 S2): the CNAMEs of a host are judged against the names of the other hosts
        return {"base_url_hostname": name, "uuid": uuid, "net": net, **({"dnsmasq_dns": await _dnsmasq_answers_dns(host)} if name else {})}
    if kind not in DNS_KINDS:
        return {}
    context: dict = {"base_url_hostname": base_url_hostname(host), "uuid": uuid, "net": net}
    if kind == "dns_host" and action == "del":
        context["alias_count"] = await _alias_count(host, uuid)
    if kind == "dns_host" and action in ("set", "del") and context["base_url_hostname"]:
        context["aliases"] = await _aliases_of(host, uuid)       # the alias names of an override are answered by it: changing it changes them (H2)
    if kind == "dns_host_alias":
        # also for a delete (1.46, H2): the preview of taking back an alias shows the parent it is removed from, and that was a bare uuid; a delete names no parent in
        # ``fields``, so nothing is checked then, only the names are read
        context["dns_labels"] = {"host": await _ensure_alias_parent(host, fields.get("host") or None)}
    if kind in UNBOUND_KINDS:
        context["apply_right"] = await _unbound_apply_right(host)
        context["ha_sync"] = await ha_sync_service.sync_role(db, host, ha_sync_service.UNBOUND)
    else:
        context["ha_sync"] = await ha_sync_service.sync_role(db, host, ha_sync_service.DNSMASQ)
        if context["base_url_hostname"]:
            context["dnsmasq_dns"] = await _dnsmasq_answers_dns(host)      # only the name of a firewall entered by name makes it matter
    if kind == "dns_acl" or (kind == "unbound_settings" and "acls.default_action" in fields):
        context["acl_state"] = await _acl_state(host)
        if context["base_url_hostname"]:
            context["own_address"] = await _own_address(host)
    if kind == "unbound_settings" and fields.get("general.dnssec") == "1":
        context["forward_all"] = _forward_all(net)
    if kind == "dns_dnsbl" and action in ("add", "set") and (action == "add" or DNSBL_NAME_FIELDS & set(fields)):
        context["dnsbl_names"] = await _dnsbl_known_names(host, net)      # None = could not be read: judged strictly
        if context["base_url_hostname"]:
            context["own_address"] = await _own_address(host)
    if kind == "dnsmasq_domain" and action != "del" and "ipset" in fields:
        aliases = await _alias_names(host)
        context["dns_labels"] = {"ipset": aliases or {}}      # the review names the alias (1.46 S2)
        context["ipset_aliases"] = aliases                    # live fix F5: the same list tells whether the chosen alias exists (None = not readable: no verdict)
    if kind == "dnsmasq_domain" and net is not None:
        context["own_addresses"] = {a for a in (_ip_of(addr.address.split("/")[0]) for i in net.interfaces for addr in i.addresses) if a is not None} \
            | {ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")}
        context["unbound_names"] = [_norm(".".join(p for p in (d.hostname, d.domain) if p)) for d in net.dns_hosts if d.enabled]
    return context


async def _ensure_alias_parent(host: OpnsenseHost, parent: str | None) -> dict[str, str]:
    """422 when the host override an alias is to belong to (``parent``, if named) is not in the firewall's list (a typo or an override that was deleted
    meanwhile). A list that cannot be read decides nothing: the firewall judges it when it saves. Returns the names of the overrides, uuid -> "host.domain"
    (empty when the list cannot be read), for the labels of the preview: the firewall names a parent by its uuid (live LBC-11)."""
    try:
        data = await _host_override_rows(host)
    except OpnsenseAPIError:
        return {}
    rows = data.get("rows") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return {}
    parents = {str(r.get("uuid")): ".".join(p for p in (str(r.get("hostname") or ""), str(r.get("domain") or "")) if p)
               for r in rows if isinstance(r, dict) and not r.get("isAlias") and r.get("uuid")}
    if parent is not None and parent not in parents:
        raise _invalid("host")
    return {k: v for k, v in parents.items() if v}


async def _alias_names(host: OpnsenseHost) -> dict[str, str] | None:
    """{uuid: name} of the firewall aliases the domain override of dnsmasq may name (its own blank form lists them, ``ipset``: the model offers the aliases of type External,
    except the system ones, ``Dnsmasq.xml`` `domainoverrides.domainoverride.ipset` filters); an empty dict = the list is readable and holds none; None when it cannot be read."""
    try:
        node = await opnsense_client.get_network_item(host, "dnsmasq_domain", None)
    except OpnsenseAPIError:
        return None
    options = node.get("ipset") if isinstance(node, dict) else None
    if isinstance(options, dict):
        return {k: str(o.get("value", k)) for k, o in options.items() if k and isinstance(o, dict)}
    return {} if options == [] else None      # an empty select arrives as `[]` (see flatten)


def dns_change_labels(kind: str, changes: list[dict], context: dict) -> dict[str, dict[str, str]]:
    """Names for ids in the ``changes`` of a preview (LBC-11): the parent override of a host alias is shown by its name, not by its uuid, and the firewall alias
    of a dnsmasq domain override likewise (1.46 S2). Only ids that are known."""
    field = {"dns_host_alias": "host", "dnsmasq_domain": "ipset"}.get(kind)
    names = (context.get("dns_labels") or {}).get(field) if field else None
    ids = {value for c in changes if c["field"] == field for value in (c["before"], c["after"]) if names and value in names}
    return {field: {i: names[i] for i in sorted(ids)}} if ids and field else {}


def assess_dns(kind: str, action: str, before: dict, after: dict, context: dict, risks: list, warnings: list, blocks: list) -> None:
    """What a change of a DNS kind risks, appended to the three lists in the order the flow always had (nothing for another kind)."""
    if kind in NAME_ONLY_KINDS:
        _assess_name(kind, before, after, context, risks)
        dns_settings.assess_object(kind, action, before, after, context, risks, warnings, blocks)      # 1.46 S2: CNAMEs and aliases of a dnsmasq host
        return
    if kind == "dhcp_range":
        dns_settings.assess_object(kind, action, before, after, context, risks, warnings, blocks)      # 1.46 S2: the sync switch of a range (no other DNS rule applies)
        return
    if kind not in DNS_KINDS:
        return
    sync = context.get("ha_sync")
    unbound = kind in UNBOUND_KINDS
    if sync is not None:
        if sync.role == "receiver":
            if unbound:
                # OPNsense syncs Unbound as a whole section: what is written here is overwritten at the next sync (F-DNS-3).
                blocks.append(risk("dns_ha_sync_target", source=sync.source_host))
            else:
                # dnsmasq: only a warning, how the sync treats it is not verified (plan 1.44, B1/P6, P2-16).
                warnings.append(risk("dhcp_ha_sync_target", service="dnsmasq", source=sync.source_host))
        elif sync.role == "unknown" and sync.reason == "sync_target_not_a_peer":
            # P2-02/S-2: the sync source names an address that is none of the cluster's nodes, so whether this one receives is unclear.
            warnings.append(risk("dns_ha_sync_target_unclear", source=sync.source_host) if unbound
                            else risk("dhcp_ha_sync_target_unclear", service="dnsmasq", source=sync.source_host))
        elif sync.role == "unknown" and unbound:
            warnings.append(risk("dns_ha_sync_unknown", hosts=", ".join(sync.unreadable)))
    if context.get("apply_right") is False:
        # The narrow right saves an override but cannot apply it: a saved change that never takes effect is worse than none.
        blocks.append(risk("dns_apply_right_missing"))
    _assess_name(kind, before, after, context, risks)
    if kind == "dns_host" and action == "del" and (context.get("alias_count") or 0) > 0:
        # OPNsense deletes the alias names of an override together with it (F-DNS-4); the preview names them.
        warnings.append(risk("dns_host_aliases_deleted", count=context["alias_count"]))
    if kind in ("dns_acl",) or (kind == "unbound_settings" and "acl_state" in context):
        _assess_acl(kind, action, before, after, context, risks, warnings)
    if kind == "unbound_settings":
        _assess_unbound_settings(before, after, context, warnings, risks)
        dns_settings.assess_unbound(before, after, risks, warnings, blocks)      # 1.46 S1
    if kind == "dnsmasq_settings":
        dns_settings.assess_dnsmasq(before, after, context, risks, warnings, blocks)      # 1.46 S2
    if kind == "dnsmasq_domain":
        _assess_dnsmasq_domain(action, before, after, context, warnings)
        dns_settings.assess_object(kind, action, before, after, context, risks, warnings, blocks)      # 1.46 S2: the alias of a domain override
    if kind == "dns_dnsbl":
        _assess_dnsbl(action, before, after, context, risks, warnings)
    if not unbound:
        warnings.append(risk("dns_dnsmasq_restart"))


def _assess_name(kind: str, before: dict, after: dict, context: dict, risks: list) -> None:
    """The way OPNexus -> firewall starts with a name lookup (R12b-3, G11); if this firewall answers it, a change here can break it. Since P2-16 (P25) the
    risk is only raised when the change concerns THAT name (``hostname_dns``); a change that cannot be told from its fields (an access list, a
    setting) asks for a confirmation too (``hostname_dns_unclear``), as does everything of dnsmasq that can matter when dnsmasq answers on port 53."""
    name = context.get("base_url_hostname")
    if not name:
        return
    if kind in NAME_ONLY_KINDS or kind in DNSMASQ_DNS_KINDS:
        if context.get("dnsmasq_dns") is False:
            return          # dnsmasq does not answer DNS here: its names and domains are not what the firewall's name is looked up in
    if kind in _UNCLEAR_KINDS:
        risks.append(risk("hostname_dns_unclear", host=name))
    elif name_hit(kind, before, after, name) or (kind == "dns_host" and "aliases" in context and _alias_hit(context["aliases"], before, after, name)):
        risks.append(risk("hostname_dns", host=name))
