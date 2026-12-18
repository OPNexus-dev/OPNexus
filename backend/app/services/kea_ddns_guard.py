"""The protection of Kea DDNS when it is WRITTEN (1.46 V2a; design `wave2-design-v1-v3` sections 2.2, 4.3 and 4.4).

Kea sends DNS updates in two steps. The DHCP server (kea-dhcp4) puts every lease change into a request for the DDNS agent (D2, `kea-dhcp-ddns`), and D2 sends it to the
authoritative DNS server of the zone, signed with a TSIG key. OPNsense models this in two places (opnsense/core 26.7.10, `models/OPNsense/Kea`):

  KeaDdns.xml          the AGENT: `general.enabled`, `general.manual_config`, `general.server_ip` (IPv4, default 127.0.0.1), `general.server_port` (default 53001).
                       Nothing else; there is no table of keys. Kind ``kea_ddns`` (a settings object, one per firewall).
  KeaDhcpv4.xml        the SUBNET: twelve `ddns_*` fields (zone, reverse zone, qualifying suffix, DNS server, port, TSIG key name, TSIG secret, algorithm, three switches, the
                       conflict mode). Kind ``kea_subnet_ddns`` (the same firewall object as ``kea_subnet``, but only an edit, and only these fields).

The TSIG secret is the one value of the Kea objects that is a secret. It has its own kind (and ``kea_subnet`` cannot write it) so that the kinds a batch may carry stay free of
secrets (network_batch_service asserts that). The kind is in ``network_kinds_dhcp.SECRET_FIELDS``, which is what keeps the secret out of the preview, the token (hashed), the history
and the undo data, and in the secret store of an approval request (the same way as the password of a CARP address). The firewall answers it in the clear: the client replaces it
by the flag ``ddns_domain_key_secret_set`` before the answer leaves ``opnsense_client`` (``get_network_item``).

The rules (the codes have a text in `network.blocks.*`, `network.risks.*` and `network.warnings.*`):

  agent        manual configuration on the firewall                          -> block   kea_ddns_manual_config
               the agent would listen on an address that is not loopback      -> block   kea_ddns_not_loopback  (it takes requests from anybody; Kea's own manual says
                                                                                           loopback only, `ddns.rst`; the same rule as the Control Agent)
               the port is the port of a running Unbound or dnsmasq           -> risk    kea_ddns_port_clash    (D2 takes its requests on UDP, like DNS)
  subnet       the DNS server is this firewall at the port of Unbound/dnsmasq -> block   kea_ddns_target_is_resolver  (they cannot take RFC 2136 updates)
               a DNS server is set and reservations with a host name exist     -> risk    kea_ddns_static_names_dropped  (count; OPNsense then no longer registers the
                                                                                           names of the reservations of the subnet in Unbound/dnsmasq, `kea.inc`
                                                                                           kea_staticmap, even while the agent is off)
               the DNS server is removed again                                 -> warning kea_ddns_static_names_return
               the TSIG key name is also used by another subnet (v4 or v6)     -> risk    kea_ddns_key_name_shared  (OPNsense keeps only the first entry of a name,
                                                                                           KeaDdns.php; whether the secrets are equal is NOT read: a secret of another
                                                                                           subnet is never read or compared)
               DNS server set while the agent is off                           -> warning kea_ddns_agent_off
               a zone that Unbound has no forward for                          -> warning kea_ddns_zone_not_forwarded
  422          zone and DNS server both or none, key name and secret both or none, an algorithm with a secret, a secret that is not Base64, host names, address, port.
  delete       a subnet with DDNS fields (kea_subnet_guard)                    -> risk    kea_subnet_del_ddns_lost

UNCHECKED live (list "to check" of 1.46 V2a): a partial `setSubnet` with `ddns_*` fields only, D2 against the BIND plugin with its `rndc-key`, the resolver rule on a real firewall.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import re

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import kea_ctrl_agent_guard, opnsense_client
from app.services.network_kinds_core import flatten, memoized
from app.services.network_kinds_core import risk as _risk
from app.services.opnsense_client import OpnsenseAPIError

AGENT_KIND, SUBNET_KIND = "kea_ddns", "kea_subnet_ddns"
ENABLED, SERVER_IP, SERVER_PORT, MANUAL = "general.enabled", "general.server_ip", "general.server_port", "general.manual_config"
AGENT_WHITELIST = {ENABLED, SERVER_IP, SERVER_PORT}

FORWARD_ZONE, REVERSE_ZONE, SUFFIX = "ddns_forward_zone", "ddns_reverse_zone", "ddns_qualifying_suffix"
SERVER, DNS_PORT = "ddns_dns_server", "ddns_dns_port"
KEY_NAME, SECRET, ALGORITHM = "ddns_domain_key_name", "ddns_domain_key_secret", "ddns_domain_key_algorithm"
NO_UPDATE, CLIENT_UPDATE, ON_RENEW, CONFLICT = "ddns_override_no_update", "ddns_override_client_update", "ddns_update_on_renew", "ddns_conflict_resolution_mode"
SECRET_SET = "ddns_domain_key_secret_set"            # read only: "1" when the firewall holds a secret for the subnet (never the value)
SWITCHES = (NO_UPDATE, CLIENT_UPDATE, ON_RENEW)
SUBNET_FIELDS = {FORWARD_ZONE, REVERSE_ZONE, SUFFIX, SERVER, DNS_PORT, KEY_NAME, SECRET, ALGORITHM, *SWITCHES, CONFLICT}
ALGORITHMS = ("hmac-md5", "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512")
CONFLICT_MODES = ("", "no-check-with-dhcid", "check-exists-with-dhcid", "no-check-without-dhcid")
DEFAULT_DNS_PORT = 53
SHOWN = 3


def base64_ok(text: str) -> bool:
    """What `Base64Field` accepts: ``base64_encode(base64_decode($value, true)) == $value`` without line breaks (strict decoding, canonical form, padding)."""
    value = text.replace("\n", "")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return False
    return base64.b64encode(raw).decode("ascii") == value


def _hostname_bad(value: str, *, ip_allowed: bool) -> bool:
    """What the firewall's HostnameField certainly refuses (blank, `/`, `*`, an empty label, a name that is not ASCII, an IP address where none is allowed).
    A trailing dot is fine (the OPNsense manual writes the zones with one). Everything else is left to the firewall."""
    if not value:
        return False
    if not value.isascii() or re.search(r"[\s/*]", value) or ".." in value or value.startswith(".") or len(value.rstrip(".")) > 253:
        return True
    if not ip_allowed:
        try:
            ipaddress.ip_address(value.rstrip("."))
            return True
        except ValueError:
            pass
    return False


def _port(text: str | None, default: int | None) -> int | None:
    """A port from a model value: empty = ``default``; None when it is no port."""
    text = (text or "").strip()
    if not text:
        return default
    return int(text) if text.isascii() and text.isdecimal() and 0 <= int(text) <= 65535 else None


def _ids(text: str) -> list[str]:
    return [part for part in (text or "").split(",") if part]


# ── the agent (kind kea_ddns) ────────────────────────────────────────────────────────────────────────────────────────────────

def validate_agent(merged: dict, touched: set[str] | None) -> None:
    """What the firewall would refuse with a bare 502: the switch is "0" or "1", the address is an IPv4 address (no mask), the port is 1 to 65535."""
    def concerns(name: str) -> bool:
        return touched is None or name in touched

    def wrong(name: str) -> None:
        raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=name)

    if concerns(ENABLED) and merged.get(ENABLED, "") not in ("0", "1"):
        wrong(ENABLED)
    if concerns(SERVER_IP) and kea_ctrl_agent_guard._address(merged.get(SERVER_IP, "")) is None:
        wrong(SERVER_IP)
    port = merged.get(SERVER_PORT, "")
    if concerns(SERVER_PORT) and not (port.isascii() and port.isdecimal() and 1 <= int(port) <= 65535):
        wrong(SERVER_PORT)


@memoized
async def _resolvers(host: OpnsenseHost) -> dict:
    """What Unbound and dnsmasq do on this firewall, for the rules above: {"unbound": {...} | None, "dnsmasq": {...} | None} with ``enabled``, ``port`` (None when the
    resolver does not answer on a port: dnsmasq with port 0), ``interfaces`` (the selected ones; empty = all) and ``regdhcpstatic``. None = that one could not be read."""
    out: dict = {"unbound": None, "dnsmasq": None}
    try:
        node = flatten("unbound_settings", await opnsense_client.get_settings_item(host, "unbound_settings",
                                                                                    ["general.enabled", "general.port", "general.active_interface", "general.regdhcpstatic"]))
        out["unbound"] = {"enabled": node.get("general.enabled") == "1", "port": _port(node.get("general.port"), DEFAULT_DNS_PORT),
                          "interfaces": _ids(node.get("general.active_interface", "")), "regdhcpstatic": node.get("general.regdhcpstatic") == "1"}
    except OpnsenseAPIError:
        pass
    try:
        node = flatten("dnsmasq_settings", await opnsense_client.get_settings_item(host, "dnsmasq_settings", ["enable", "port", "interface", "regdhcpstatic"]))
        port = _port(node.get("port"), DEFAULT_DNS_PORT)
        out["dnsmasq"] = {"enabled": node.get("enable") == "1", "port": port if port else None, "interfaces": _ids(node.get("interface", "")),
                          "regdhcpstatic": node.get("regdhcpstatic") == "1"}
    except OpnsenseAPIError:
        pass
    return out


def _clash(resolvers: dict, port: int | None):
    """The resolvers (name, settings) that run and answer on ``port``."""
    if port is None:
        return []
    return [(name, r) for name, r in (("Unbound", resolvers.get("unbound")), ("dnsmasq", resolvers.get("dnsmasq")))
            if r and r["enabled"] and r["port"] == port]


async def read_agent(host: OpnsenseHost, fields: dict) -> dict:
    """What ``assess_agent`` needs: whether the agent is set to a hand-written configuration (``manual``: True / False / None when it cannot be read), and the resolvers when the
    change names the port or switches the agent on."""
    ctx: dict = {"manual": None}
    try:
        node = flatten(AGENT_KIND, await opnsense_client.get_settings_item(host, AGENT_KIND, [MANUAL]))
        if MANUAL in node:
            ctx["manual"] = node[MANUAL] == "1"
    except OpnsenseAPIError:
        pass
    if SERVER_PORT in fields or fields.get(ENABLED) == "1":
        ctx["resolvers"] = await _resolvers(host)
    return ctx


def assess_agent(before: dict, after: dict, ctx: dict | None, risks: list, warnings: list, blocks: list) -> None:
    """The verdicts of the module docstring for the agent. Pure: ``before`` and ``after`` hold the whitelisted dotted paths, ``ctx`` is ``read_agent``."""
    ctx = ctx or {}
    if ctx.get("manual") is True:
        blocks.append(_risk("kea_ddns_manual_config"))      # OPNsense then ignores every value saved here
    address = after.get(SERVER_IP, "")
    opened = after.get(ENABLED, "") == "1" or address != before.get(SERVER_IP, "")
    if opened and not kea_ctrl_agent_guard.is_loopback(address):
        blocks.append(_risk("kea_ddns_not_loopback", address=address[:45] or "-"))
    if after.get(ENABLED, "") == "1" and (after.get(SERVER_PORT, "") != before.get(SERVER_PORT, "") or before.get(ENABLED, "") != "1"):
        for name, _resolver in _clash(ctx.get("resolvers") or {}, _port(after.get(SERVER_PORT), None)):
            risks.append(_risk("kea_ddns_port_clash", port=after[SERVER_PORT][:6], service=name))


# ── the DDNS fields of a subnet (kind kea_subnet_ddns) ─────────────────────────────────────────────────────────────────────────

def validate_subnet(merged: dict, touched: set[str] | None) -> None:
    """What the firewall would refuse with a bare 502 (the constraints of KeaDhcpv4.xml), as a 422 with the field name. ``merged`` = the subnet as it will be: what the
    firewall holds plus the change; it holds the secret only when the change sends it, and the flag ``ddns_domain_key_secret_set`` for the one the firewall holds. ``touched``
    = the fields the change sends (None = everything is judged): an unrelated edit of a subnet that was already odd is not stopped for it."""
    def concerns(*names: str) -> bool:
        return touched is None or bool(touched.intersection(names))

    def wrong(name: str) -> None:
        raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=name)

    zone, server = merged.get(FORWARD_ZONE, "").strip(), merged.get(SERVER, "").strip()
    if concerns(FORWARD_ZONE, SERVER) and bool(zone) != bool(server):
        wrong(FORWARD_ZONE if server else SERVER)                  # "Forward zone and DNS server must either both be set or left empty."
    for name, ip_allowed in ((FORWARD_ZONE, False), (REVERSE_ZONE, False), (SUFFIX, True)):
        if concerns(name) and _hostname_bad(merged.get(name, "").strip(), ip_allowed=ip_allowed):
            wrong(name)
    if concerns(SERVER) and server:
        try:
            ipaddress.ip_address(server)                            # an address without a mask (NetworkField, NetMaskAllowed N); a v4 or a v6 address
        except ValueError:
            wrong(SERVER)
    if concerns(DNS_PORT) and merged.get(DNS_PORT, "").strip() and not (_port(merged[DNS_PORT], None) or 0) >= 1:
        wrong(DNS_PORT)
    algorithm = merged.get(ALGORITHM, "")
    if concerns(ALGORITHM) and algorithm and algorithm not in ALGORITHMS:
        wrong(ALGORITHM)
    for name in SWITCHES:
        if concerns(name) and merged.get(name, "") not in ("", "0", "1"):
            wrong(name)
    if concerns(CONFLICT) and merged.get(CONFLICT, "") not in CONFLICT_MODES:
        wrong(CONFLICT)
    key_name = merged.get(KEY_NAME, "").strip()
    secret_sent = SECRET in merged
    has_secret = bool(merged[SECRET].strip()) if secret_sent else merged.get(SECRET_SET) == "1"
    if concerns(KEY_NAME, SECRET):
        if bool(key_name) != has_secret:
            wrong(SECRET if key_name else KEY_NAME)                 # "TSIG name and secret must either both be set or left empty."
        if secret_sent and merged[SECRET].strip() and not base64_ok(merged[SECRET].strip()):
            wrong(SECRET)
    if concerns(KEY_NAME, SECRET, ALGORITHM) and has_secret and not algorithm:
        wrong(ALGORITHM)                                            # "An algorithm is required if a TSIG secret is set."


def _normal_zone(text: str) -> str:
    return text.strip().rstrip(".").lower()


async def read_subnet(host: OpnsenseHost, uuid: str | None, fields: dict, net) -> dict:
    """What ``assess_subnet`` needs, read only as far as the change touches it: the agent's switch (a DNS server or zone is sent), the resolvers (the server, port or
    a zone is sent), the key names of the other subnets (a key name is sent), and from the inventory ``net`` the addresses of the firewall, the Unbound forwards and the
    reservations with a host name of this subnet. A read that fails leaves its entry out: that rule gives no verdict."""
    sent = set(fields)
    ctx: dict = {"sent": sent}
    if sent & {SERVER, FORWARD_ZONE}:
        try:
            enabled = (await opnsense_client.kea_ddns_settings(host)).get("enabled")
            ctx["agent_enabled"] = str(enabled) == "1" if enabled is not None else None
        except OpnsenseAPIError:
            ctx["agent_enabled"] = None
    if sent & {SERVER, DNS_PORT, FORWARD_ZONE, REVERSE_ZONE}:
        ctx["resolvers"] = await _resolvers(host)
    if KEY_NAME in sent and fields.get(KEY_NAME, "").strip():
        names = await opnsense_client.kea_ddns_key_names(host)
        wanted = fields[KEY_NAME].strip()
        ctx["key_users"] = [row["subnet"] or "?" for family in ("v4", "v6") for row in names[family] or []
                            if row["key_name"] == wanted and not (family == "v4" and row["uuid"] == uuid)]
    own: dict = {}
    for iface in net.interfaces:
        for address in iface.addresses:
            try:
                own[ipaddress.ip_interface(address.address.strip()).ip] = iface.identifier
            except ValueError:
                continue
    ctx["own"] = own
    ctx["forwards"] = {_normal_zone(f.domain) for f in net.dns_forwards if f.enabled and f.kind == "forward" and f.domain.strip()}
    known = next((s for s in net.kea_subnets if s.uuid == uuid), None)
    ctx["static_names"] = sum(1 for r in net.kea_reservations if known and r.subnet == known.subnet and r.hostname.strip() and r.ip_address.strip())
    return ctx


def _registering(resolvers: dict | None) -> bool | None:
    """Whether a running resolver registers the static leases (`regdhcpstatic`): True / False, None when a resolver could not be read (the strict side: it may)."""
    if not resolvers:
        return None
    states = [r for r in (resolvers.get("unbound"), resolvers.get("dnsmasq")) if r is not None]
    if any(r["enabled"] and r["regdhcpstatic"] for r in states):
        return True
    return None if len(states) < 2 else False


def _listens(resolver: dict, ident: str | None, loopback: bool) -> bool:
    return loopback or not resolver["interfaces"] or (ident is not None and ident in resolver["interfaces"])


def assess_subnet(before: dict, after: dict, ctx: dict | None, risks: list, warnings: list, blocks: list) -> None:
    """The verdicts of the module docstring for the DDNS fields of a subnet. Pure: ``before`` and ``after`` hold the whitelisted fields (and the flag), ``ctx`` is ``read_subnet``.
    The secret is never looked at here: it appears in no verdict and in no parameter."""
    ctx = ctx or {}
    sent = ctx.get("sent") or set()
    server_before, server_after = before.get(SERVER, "").strip(), after.get(SERVER, "").strip()
    resolvers = ctx.get("resolvers")
    if server_after and sent & {SERVER, DNS_PORT} and resolvers:
        try:
            target = ipaddress.ip_address(server_after)
        except ValueError:
            target = None
        if target is not None and (target.is_loopback or target in (ctx.get("own") or {})):
            port = _port(after.get(DNS_PORT), DEFAULT_DNS_PORT)
            ident = (ctx.get("own") or {}).get(target)
            for name, resolver in _clash(resolvers, port):
                if _listens(resolver, ident, target.is_loopback):
                    blocks.append(_risk("kea_ddns_target_is_resolver", address=server_after[:45], port=port, service=name))
                    break
    if SERVER in sent and ctx.get("static_names") and (bool(server_before) != bool(server_after)) and _registering(resolvers) is not False:
        # `kea_staticmap` skips the reservations of a subnet with a DNS server, whether or not the agent runs (kea.inc, 26.7.10)
        if server_after:
            risks.append(_risk("kea_ddns_static_names_dropped", count=ctx["static_names"]))
        else:
            warnings.append(_risk("kea_ddns_static_names_return", count=ctx["static_names"]))
    if server_after and sent & {SERVER, FORWARD_ZONE} and ctx.get("agent_enabled") is False:
        warnings.append(_risk("kea_ddns_agent_off"))
    users = ctx.get("key_users") or []
    if users and after.get(KEY_NAME, "").strip() and after.get(KEY_NAME) != before.get(KEY_NAME):
        risks.append(_risk("kea_ddns_key_name_shared", count=len(users), subnets=", ".join(users[:SHOWN])[:120]))
    unbound = (resolvers or {}).get("unbound")
    if unbound and unbound["enabled"] and sent & {FORWARD_ZONE, REVERSE_ZONE}:
        missing = [zone for zone in (after.get(FORWARD_ZONE, ""), after.get(REVERSE_ZONE, "")) if zone.strip() and _normal_zone(zone) not in (ctx.get("forwards") or set())]
        if missing:
            warnings.append(_risk("kea_ddns_zone_not_forwarded", zones=", ".join(z.strip() for z in missing)[:200]))
