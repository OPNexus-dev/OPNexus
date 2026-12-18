"""1.46 S1 and S2: the rest of the Unbound and dnsmasq settings and the missing fields of the dnsmasq objects, with their rules.

What this module holds (``network_kinds_dns`` merges the tables and calls the two hooks, like it does for every other DNS kind):
  * S1: 40 more fields of ``unbound_settings`` (11 of the general section, 29 of the advanced one; with the 16 that were writable before that is 56 of 60);
  * S2: 22 more fields of ``dnsmasq_settings`` (13 at the root, 9 under ``dhcp``; with the 10 before that is 32 of 37), the fields ``cnames``, ``aliases``,
    ``set_tag`` and ``comments`` of ``dhcp_host``, ``ipset`` of ``dnsmasq_domain``, ``set_tag`` and ``nosync`` of ``dhcp_range``.
NEVER writable, and tested not to be: the core switches. Unbound ``general.enabled``, ``general.port``, ``general.active_interface``, ``general.outgoing_interface``;
dnsmasq ``enable``, ``port``, ``dns_port``, ``interface``, ``dhcp.no_interface`` (package S3: they need a lock-out calculation of their own).

Sources (opnsense/core, tag 26.7.10 = commit 4092e306, read for this package):
  * ``src/opnsense/mvc/app/models/OPNsense/Unbound/Unbound.xml`` (model 1.0.15): the field names, the types and the option lists. The model gives NO bounds for
    the numeric fields (``NumericField`` accepts any number from -99999999999999 to 99999999999999, a decimal too), and ``msgcachesize`` / ``rrsetcachesize`` have a
    mask that is not anchored. What reaches ``unbound.conf`` is written as ``key: value`` by ``service/templates/OPNsense/Unbound/core/advanced.conf``, so
    a value Unbound cannot read stops the resolver. The limits below are therefore OPNexus's own: digits only, and the lower bound that Unbound's manual
    (unbound.conf(5)) names ("outgoing-range ... must be at least 1"). They are stricter than the model on purpose and are not claimed to come from it.
  * ``src/opnsense/mvc/app/models/OPNsense/Dnsmasq/Dnsmasq.xml`` (model 1.0.9) and ``Dnsmasq.php`` (cross rules), ``service/templates/OPNsense/Dnsmasq/dnsmasq.conf``
    (what each field does), ``mvc/app/controllers/OPNsense/Dnsmasq/forms/*.xml`` (the help the firewall's own form gives).
  * ``etc/inc/plugins.inc.d/unbound.inc`` (what ``dns64``, ``noarecords``, ``local_zone_type``, ``enable_wpad``, ``noregrecords`` do).
UNCHECKED against a live firewall until the live step of the package (see the report): that the partial ``set`` keeps every field it does not name for the
new paths, the read-back of the list-shaped selects ``logverbosity`` and ``valloglevel`` (``select_list_as_dict``), and the lower bounds that are OPNexus's.
"""
import ipaddress
import re
from typing import NamedTuple

from app.errors import ErrorCode, api_error
from app.services.network_kinds_core import risk

INT32 = 2_147_483_647


class Spec(NamedTuple):
    kind: str                       # bool | int | option | memsize | net6
    lo: int = 0
    hi: int = INT32
    options: tuple = ()
    required: bool = False          # an empty value is refused (the model says Required)


_BOOL = Spec("bool")

# The values of `local_zone_type` (Unbound.xml general.local_zone_type OptionValues, in the model's order).
LOCAL_ZONE_TYPES = ("transparent", "always_nxdomain", "always_refuse", "always_transparent", "deny", "inform", "inform_deny", "nodefault", "refuse", "static",
                    "typetransparent")
# The types under which a name of the firewall's own domain that is not in the local data is NOT looked up any more (Unbound's manual, local-zone):
# deny drops it, refuse answers REFUSED, static and always_nxdomain answer NXDOMAIN or NODATA, always_refuse answers REFUSED, inform_deny drops it.
LOCAL_ZONE_CLOSED = frozenset({"deny", "refuse", "static", "always_nxdomain", "always_refuse", "inform_deny"})
# The types that write the address of every client that asks into the log (inform, inform_deny).
LOCAL_ZONE_LOGGING = frozenset({"inform", "inform_deny"})
# RFC 6052 prefix lengths; Unbound's manual says the DNS64 prefix "must be /96 or shorter".
DNS64_PREFIX_LENGTHS = (32, 40, 48, 56, 64, 96)

# Unbound, path -> spec. The 11 + 29 fields that were not writable before 1.46 (the four core switches are not among them).
UNBOUND_SPEC: dict[str, Spec] = {
    "general.stats": _BOOL, "general.dns64": _BOOL, "general.dns64prefix": Spec("net6"), "general.noarecords": _BOOL, "general.noreglladdr6": _BOOL,
    "general.noregrecords": _BOOL, "general.txtsupport": _BOOL, "general.cacheflush": _BOOL, "general.safesearch": _BOOL,
    "general.local_zone_type": Spec("option", options=LOCAL_ZONE_TYPES, required=True), "general.enable_wpad": _BOOL,
    "advanced.belownxdomain": _BOOL, "advanced.aggressivensec": _BOOL, "advanced.serveexpired": _BOOL, "advanced.serveexpiredttlreset": _BOOL,
    "advanced.qnameminstrict": _BOOL, "advanced.extendedstatistics": _BOOL, "advanced.logtagqueryreply": _BOOL, "advanced.logservfail": _BOOL,
    "advanced.loglocalactions": _BOOL, "advanced.infrakeepprobing": _BOOL,
    "advanced.serveexpiredreplyttl": Spec("int"), "advanced.serveexpiredttl": Spec("int"), "advanced.serveexpiredclienttimeout": Spec("int"),
    "advanced.outgoingnumtcp": Spec("int", hi=65535), "advanced.incomingnumtcp": Spec("int", hi=65535),
    "advanced.numqueriesperthread": Spec("int", lo=1, hi=1_000_000), "advanced.outgoingrange": Spec("int", lo=1, hi=65535),
    "advanced.jostletimeout": Spec("int"), "advanced.discardtimeout": Spec("int"),
    "advanced.cachemaxttl": Spec("int", lo=1), "advanced.cachemaxnegativettl": Spec("int"), "advanced.cacheminttl": Spec("int"),
    "advanced.infrahostttl": Spec("int"), "advanced.infracachenumhosts": Spec("int", lo=1, hi=10_000_000), "advanced.unwantedreplythreshold": Spec("int"),
    "advanced.logverbosity": Spec("option", options=("0", "1", "2", "3", "4", "5"), required=True),
    "advanced.valloglevel": Spec("option", options=("0", "1", "2"), required=True),
    "advanced.msgcachesize": Spec("memsize"), "advanced.rrsetcachesize": Spec("memsize"),
}
# dnsmasq, path -> spec: the 13 + 9 fields that were not writable before 1.46 (`enable`, `port`, `dns_port`, `interface` and `dhcp.no_interface` are not among them).
DNSMASQ_SPEC: dict[str, Spec] = {
    "dhcpfirst": _BOOL, "no_resolv": _BOOL, "log_queries": _BOOL, "no_hosts": _BOOL, "expand_hosts": _BOOL, "strictbind": _BOOL,
    # `dns-forward-max=0` would leave no room for a single forwarded query: the model allows 0 (MinimumValue), OPNexus does not.
    "dns_forward_max": Spec("int", lo=1), "cache_size": Spec("int", hi=10_000_000), "local_ttl": Spec("int"),
    "add_mac": Spec("option", options=("", "standard", "base64", "text")), "add_subnet": _BOOL, "strip_subnet": _BOOL, "no_ident": _BOOL,
    "dhcp.local": _BOOL,
    # the model allows 0; `dhcp-lease-max=0` is not described by dnsmasq's manual, so only a real limit (or none = empty) is sent
    "dhcp.lease_max": Spec("int", lo=1),
    "dhcp.default_fw_rules": _BOOL, "dhcp.reply_delay": Spec("int", hi=60), "dhcp.enable_ra": _BOOL, "dhcp.host_ping": _BOOL, "dhcp.nosync": _BOOL,
    "dhcp.log_dhcp": _BOOL, "dhcp.log_quiet": _BOOL,
}
UNBOUND_FIELDS = frozenset(UNBOUND_SPEC)
DNSMASQ_FIELDS = frozenset(DNSMASQ_SPEC)
SPECS: dict[tuple[str, str], Spec] = {**{("unbound_settings", p): s for p, s in UNBOUND_SPEC.items()}, **{("dnsmasq_settings", p): s for p, s in DNSMASQ_SPEC.items()}}

# The fields of the dnsmasq objects (S2): a list of names, a reference to another object (the uuid of a tag or of an alias), a plain text.
HOST_NAME_LISTS = ("cnames", "aliases")
HOST_FIELDS = ("cnames", "aliases", "set_tag", "comments")
RANGE_FIELDS = ("set_tag", "nosync")
DOMAIN_FIELDS = ("ipset",)
NAME_LIST_FIELDS = {("dhcp_host", f) for f in HOST_NAME_LISTS}
MAX_NAMES = 100
_LABEL = re.compile(r"(?![_-])[A-Za-z0-9_-]{1,63}")      # Dnsmasq/FieldTypes/HostnameField.php: one label of a name
_REF = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_INTEGER = re.compile(r"0|[1-9][0-9]{0,9}")
_MEMSIZE = re.compile(r"([1-9][0-9]{0,9})([kKmMgG]?)")
_BYTES_PER = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}
MAX_CACHE_BYTES = 64 * 1024 ** 3


def _invalid(field: str) -> Exception:
    return api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=field[:40])


def _entries(text: str) -> list[str]:
    return [part.strip() for part in re.split(r"[,\s]+", text or "") if part.strip()]


def memory_bytes(text: str) -> int | None:
    """``4m`` -> 4194304; None for an empty or unreadable value (a plain number is in bytes, k/m/g are powers of 1024: unbound.conf(5) msg-cache-size)."""
    match = _MEMSIZE.fullmatch((text or "").strip())
    return int(match.group(1)) * _BYTES_PER[match.group(2).lower()] if match else None


def _valid_name(name: str) -> bool:
    return 0 < len(name) <= 255 and all(_LABEL.fullmatch(label) for label in name.split("."))


def _net6_ok(text: str) -> bool:
    """An IPv6 network with its length (NetMaskRequired, AddressFamily ipv6 in the model), no host bits, of a length RFC 6052 knows (Unbound: /96 or shorter)."""
    try:
        network = ipaddress.IPv6Network(text, strict=True)
    except ValueError:
        return False
    return "/" in text and network.prefixlen in DNS64_PREFIX_LENGTHS


def _value_ok(spec: Spec, value: str) -> bool:
    if value == "":
        return not spec.required and spec.kind != "bool"
    if spec.kind == "bool":
        return value in ("0", "1")
    if spec.kind == "option":
        return value in spec.options
    if spec.kind == "int":
        return _INTEGER.fullmatch(value) is not None and spec.lo <= int(value) <= spec.hi
    if spec.kind == "memsize":
        size = memory_bytes(value)
        return size is not None and 0 < size <= MAX_CACHE_BYTES
    if spec.kind == "net6":
        return _net6_ok(value)
    return False


def validate(kind: str, sent: dict) -> None:
    """The shape of the fields of this module that are SENT, as a 422 naming the field (before any read of the firewall). An empty number or size is allowed
    (the firewall's own default); a switch is 0 or 1; an option is one of the model's; a name list holds names of labels (no wildcard, no trailing dot), none twice."""
    for name, value in sent.items():
        spec = SPECS.get((kind, name))
        if spec is not None and not _value_ok(spec, value):
            raise _invalid(name)
    if kind == "dhcp_host":
        for name in HOST_NAME_LISTS:
            if name in sent:
                items = _entries(sent[name])
                keys = [i.lower() for i in items]
                if len(items) > MAX_NAMES or not all(_valid_name(i) for i in items) or len(set(keys)) != len(keys):
                    raise _invalid(name)
        if "set_tag" in sent and sent["set_tag"] and _REF.fullmatch(sent["set_tag"]) is None:
            raise _invalid("set_tag")
    if kind == "dhcp_range":
        if "set_tag" in sent and sent["set_tag"] and _REF.fullmatch(sent["set_tag"]) is None:
            raise _invalid("set_tag")
        if "nosync" in sent and sent["nosync"] not in ("0", "1"):
            raise _invalid("nosync")
    if kind == "dnsmasq_domain" and "ipset" in sent and sent["ipset"] and _REF.fullmatch(sent["ipset"]) is None:
        raise _invalid("ipset")


# ── the rules ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _on(before: dict, after: dict, key: str) -> bool:
    return after.get(key) == "1" and before.get(key) != "1"


def _off(before: dict, after: dict, key: str) -> bool:
    return after.get(key) == "0" and before.get(key) == "1"


def _number(state: dict, key: str, default: int | None = None) -> int | None:
    text = (state.get(key) or "").strip()
    return int(text) if _INTEGER.fullmatch(text) else default


def _fields(keys) -> str:
    return ", ".join(keys)


def _privacy_note(warnings: list) -> None:
    """The data protection note of the query log, once per preview however many settings and rules of the change call for it (P12 N6)."""
    if not any(w.get("code") == "dns_query_logging_privacy" for w in warnings):
        warnings.append(risk("dns_query_logging_privacy"))


def assess_unbound(before: dict, after: dict, risks: list, warnings: list, blocks: list) -> None:
    """What the new Unbound settings can break, named before they are applied (S1). Only a field that CHANGES counts; ``after`` is the whole state.
      risk  dns_local_zone_restrictive   the type of the local zone no longer looks up names of the firewall's own domain that are not local data
      risk  dns_dns64_on                 DNS64 invents AAAA answers: right only behind a NAT64 gateway
      risk  dns_noarecords_on            with DNS64, A records are no longer answered
      risk  dns_wpad_on                  clients are told where to fetch a proxy configuration (wpad.dat) from the firewall
      risk  dns_own_records_off          the firewall's own name stops resolving on its resolver
      risk  dns_qname_strict             strict QNAME minimisation: names whose servers answer wrongly to the shortened query no longer resolve
      risk  dns_tcp_disabled             0 TCP buffers: no TCP from clients (large answers, DNS over TCP) or none to the servers
      risk  dns_capacity_low             a limit so low that queries are dropped under load
      risk  dns_cache_memory_large       a cache of 1 GiB or more
      risk  dns_cache_min_ttl_high       a minimum cache time of more than an hour: answers outlive the change of their owner
      block dns_cache_ttl_inverted       minimum cache time above the maximum
      warning dns_serve_expired_on, dns_cacheflush_on, dns_safesearch_on, dns_txtsupport_on, dns_hardening_off, dns_unwanted_threshold_low,
              dns_noarecords_without_dns64, dns_verbosity_high; and the data protection note of the query log (existing code ``dns_query_logging_privacy``)."""
    def changed(key: str) -> bool:
        return after.get(key) != before.get(key)

    zone = after.get("general.local_zone_type") or ""
    if changed("general.local_zone_type"):
        if zone in LOCAL_ZONE_CLOSED:
            risks.append(risk("dns_local_zone_restrictive", type=zone))
        if zone in LOCAL_ZONE_LOGGING:
            _privacy_note(warnings)
    if _on(before, after, "general.dns64") or (after.get("general.dns64") == "1" and changed("general.dns64prefix")):
        risks.append(risk("dns_dns64_on"))
    if _on(before, after, "general.noarecords"):
        if after.get("general.dns64") == "1":
            risks.append(risk("dns_noarecords_on"))
        else:
            warnings.append(risk("dns_noarecords_without_dns64"))
    if _on(before, after, "general.enable_wpad"):
        risks.append(risk("dns_wpad_on"))
    own_off = [k.split(".")[-1] for k in ("general.noregrecords", "general.noreglladdr6") if _on(before, after, k)]
    if own_off:
        risks.append(risk("dns_own_records_off", settings=_fields(own_off)))
    if _on(before, after, "advanced.qnameminstrict"):
        risks.append(risk("dns_qname_strict"))
    tcp = [k.split(".")[-1] for k in ("advanced.incomingnumtcp", "advanced.outgoingnumtcp") if changed(k) and after.get(k) == "0"]
    if tcp:
        risks.append(risk("dns_tcp_disabled", settings=_fields(tcp)))
    low = [k.split(".")[-1] for k, floor in (("advanced.numqueriesperthread", 64), ("advanced.outgoingrange", 32), ("advanced.infracachenumhosts", 100))
           if changed(k) and (_number(after, k) is not None and _number(after, k) < floor)]
    if low:
        risks.append(risk("dns_capacity_low", settings=_fields(low)))
    big = [k.split(".")[-1] for k in ("advanced.msgcachesize", "advanced.rrsetcachesize") if changed(k) and (memory_bytes(after.get(k, "")) or 0) >= 1024 ** 3]
    if big:
        risks.append(risk("dns_cache_memory_large", settings=_fields(big)))
    minimum, maximum = _number(after, "advanced.cacheminttl", 0), _number(after, "advanced.cachemaxttl", 86400)
    if (changed("advanced.cacheminttl") or changed("advanced.cachemaxttl")) and minimum is not None and maximum is not None and minimum > maximum:
        blocks.append(risk("dns_cache_ttl_inverted", minimum=minimum, maximum=maximum))
    elif changed("advanced.cacheminttl") and (minimum or 0) > 3600:
        risks.append(risk("dns_cache_min_ttl_high", seconds=minimum))
    if _on(before, after, "advanced.serveexpired"):
        warnings.append(risk("dns_serve_expired_on"))
    if _on(before, after, "general.cacheflush"):
        warnings.append(risk("dns_cacheflush_on"))
    if _on(before, after, "general.safesearch"):
        warnings.append(risk("dns_safesearch_on"))
    if _on(before, after, "general.txtsupport"):
        warnings.append(risk("dns_txtsupport_on"))
    weakened = [k.split(".")[-1] for k in ("advanced.belownxdomain", "advanced.aggressivensec") if _off(before, after, k)]
    if weakened:
        warnings.append(risk("dns_hardening_off", settings=_fields(weakened)))
    threshold = _number(after, "advanced.unwantedreplythreshold")
    if changed("advanced.unwantedreplythreshold") and threshold is not None and 0 < threshold < 10_000:
        warnings.append(risk("dns_unwanted_threshold_low", value=threshold))
    logging = [k.split(".")[-1] for k in ("advanced.logservfail", "advanced.loglocalactions", "advanced.logtagqueryreply") if _on(before, after, k)]
    verbosity, was = _number(after, "advanced.logverbosity", 1), _number(before, "advanced.logverbosity", 1)
    if (verbosity or 0) >= 3 > (was or 0):
        logging.append("logverbosity")          # level 3 writes every query (unbound.conf(5) verbosity)
    if _number(after, "advanced.valloglevel", 0) and not _number(before, "advanced.valloglevel", 0):
        logging.append("valloglevel")
    if logging:
        _privacy_note(warnings)
    if (verbosity or 0) >= 4 > (was or 0):
        warnings.append(risk("dns_verbosity_high"))


def assess_dnsmasq(before: dict, after: dict, context: dict, risks: list, warnings: list, blocks: list) -> None:
    """What the new dnsmasq settings can break (S2). Only a field that changes counts.
      risk  dnsmasq_no_resolv            no forwarding to the system's name servers: unknown names get no answer unless a domain override takes them
      risk  dnsmasq_strictbind           binds the addresses the interfaces have now: a CARP address or a changed address is not served
      risk  dnsmasq_default_fw_rules_off no automatic rules for DHCP: clients cannot get or renew an address unless own rules allow it
      risk  dnsmasq_enable_ra            router advertisements for every DHCPv6 range (clients of other routers can be disturbed)
      risk  dnsmasq_client_info_forwarded the address or MAC of every client goes to the upstream server with each query
      risk  dnsmasq_reply_delay_high     10 seconds or more of delay before the OFFER
      risk  dnsmasq_lease_max_low        fewer than 20 leases
      block dnsmasq_log_exclusive        "log DHCP options" and "quiet log" together (the firewall refuses)
      warning dnsmasq_host_ping_off, dnsmasq_lease_max, dnsmasq_reply_delay, dnsmasq_cache_off, dnsmasq_dhcp_local_off, dnsmasq_dhcp_logging_privacy,
              dnsmasq_nosync_dhcp (only on a firewall that takes part in the OPNsense config sync), and the data protection note of the query log."""
    def changed(key: str) -> bool:
        return after.get(key) != before.get(key)

    if _on(before, after, "no_resolv"):
        risks.append(risk("dnsmasq_no_resolv"))
    if _on(before, after, "strictbind"):
        risks.append(risk("dnsmasq_strictbind"))
    if _off(before, after, "dhcp.default_fw_rules"):
        risks.append(risk("dnsmasq_default_fw_rules_off"))
    if _on(before, after, "dhcp.enable_ra"):
        risks.append(risk("dnsmasq_enable_ra"))
    forwarded = [k for k in ("add_mac", "add_subnet") if (after.get(k) not in ("", "0", None)) and changed(k)]
    if forwarded:
        risks.append(risk("dnsmasq_client_info_forwarded", settings=_fields(forwarded)))
    delay = _number(after, "dhcp.reply_delay")
    if changed("dhcp.reply_delay") and delay:
        if delay >= 10:
            risks.append(risk("dnsmasq_reply_delay_high", seconds=delay))
        else:
            warnings.append(risk("dnsmasq_reply_delay", seconds=delay))
    maximum = _number(after, "dhcp.lease_max")
    if changed("dhcp.lease_max") and maximum:
        if maximum < 20:
            risks.append(risk("dnsmasq_lease_max_low", count=maximum))
        else:
            warnings.append(risk("dnsmasq_lease_max", count=maximum))
    if after.get("dhcp.log_dhcp") == "1" and after.get("dhcp.log_quiet") == "1" and (changed("dhcp.log_dhcp") or changed("dhcp.log_quiet")):
        blocks.append(risk("dnsmasq_log_exclusive"))
    if _off(before, after, "dhcp.host_ping"):
        warnings.append(risk("dnsmasq_host_ping_off"))
    if _on(before, after, "log_queries"):
        warnings.append(risk("dns_query_logging_privacy"))
    if _on(before, after, "dhcp.log_dhcp"):
        warnings.append(risk("dnsmasq_dhcp_logging_privacy"))
    if after.get("cache_size") == "0" and changed("cache_size"):
        warnings.append(risk("dnsmasq_cache_off"))
    if _off(before, after, "dhcp.local"):
        warnings.append(risk("dnsmasq_dhcp_local_off"))
    sync = context.get("ha_sync")
    if changed("dhcp.nosync") and sync is not None and sync.role in ("source", "receiver"):
        warnings.append(risk("dnsmasq_nosync_dhcp"))


def assess_object(kind: str, action: str, before: dict, after: dict, context: dict, risks: list, warnings: list, blocks: list) -> None:
    """The fields of the dnsmasq objects (S2).
      block dnsmasq_cname_is_host        a CNAME is the name of a host entry (the firewall refuses it: "overlaps with a host and domain combination")
      block dnsmasq_ipset_wildcard       an alias for the addresses of the domain "*" (the firewall refuses: "Top level wildcard entries are not allowed for Ipset")
      block dnsmasq_ipset_unknown_alias  (live fix F5) the alias is not in the list the firewall's own form offers (aliases of type External, no system alias): the firewall
                                         refuses it only when it is applied; judged when the alias is new or changes, and only when the list could be read
      warning dnsmasq_aliases_need_ip    aliases only get records when the host has an address
      warning dnsmasq_ipset_effect       every address a client resolves for the domain is added to the firewall alias, for good
      warning dnsmasq_nosync_range       the range no longer follows the OPNsense config sync (only on a firewall that takes part in it)"""
    if action == "del":
        return
    if kind == "dhcp_host":
        net = context.get("net")
        cnames = {c.lower() for c in _entries(after.get("cnames", ""))}
        if cnames and ("cnames" in context.get("sent", {}) or "host" in context.get("sent", {}) or "domain" in context.get("sent", {}) or action == "add"):
            own = ".".join(p for p in (after.get("host", ""), after.get("domain", "")) if p).lower()
            taken = {own} if own else set()
            if net is not None:
                taken |= {".".join(p for p in (h.host, h.domain) if p).lower() for h in net.dhcp_hosts if h.uuid != context.get("uuid") and h.host}
            overlap = sorted(cnames & taken)
            if overlap:
                blocks.append(risk("dnsmasq_cname_is_host", names=", ".join(overlap[:5]), count=len(overlap)))
        if _entries(after.get("aliases", "")) and not (after.get("ip") or "").strip() and ("aliases" in context.get("sent", {}) or action == "add"):
            warnings.append(risk("dnsmasq_aliases_need_ip"))
    elif kind == "dnsmasq_domain":
        if (after.get("ipset") or "").strip():
            if (after.get("domain") or "").strip() == "*":
                blocks.append(risk("dnsmasq_ipset_wildcard"))
            elif after.get("ipset") != before.get("ipset"):
                known = context.get("ipset_aliases")
                if known is not None and after["ipset"] not in known:
                    blocks.append(risk("dnsmasq_ipset_unknown_alias"))
                else:
                    warnings.append(risk("dnsmasq_ipset_effect"))
    elif kind == "dhcp_range":
        sync = context.get("dhcp_ha_sync")
        if (after.get("nosync") or "0") != (before.get("nosync") or "0") and sync is not None and sync.role in ("source", "receiver"):
            warnings.append(risk("dnsmasq_nosync_range"))
