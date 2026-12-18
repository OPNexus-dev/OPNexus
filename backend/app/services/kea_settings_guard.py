"""The protection of Kea's settings (1.44 Phase 2, P2-15; plan section 6.4).

Changing the general settings of Kea (on or off, the interfaces it serves, the lease time, the firewall rules; since 1.45 also the three fields of the
high availability, whose rules are in ``kea_ha_guard``) can switch DHCP off for a network, put
a second DHCP server on a network, or - with ANY save, a side effect of the firewall (live L-B1, F-5) - reset gateway, DNS and NTP servers of the
subnets that collect their options automatically. The change flow asks here what the change does to the subnets, the leases and the other DHCP
services, then ``assess`` turns the answer into the verdicts of 6.4:

    manual_config = 1                                             -> block   kea_manual_config
    Kea comes ON while a dnsmasq DHCP range is active             -> block   kea_blocked_by_dnsmasq (both bind UDP port 67; live 1.44 LBC-1; cannot be
                                                                              told: risk dhcp_service_conflict_unknown)
    Kea comes ON while ISC dhcpd runs on ANY interface            -> block   kea_blocked_by_isc (dhcpd holds UDP *:67; live 1.44 LD-1; cannot be told:
                                                                              risk dhcp_service_conflict_unknown; set up but not running: risk
                                                                              dhcp_isc_configured_inactive)
    an interface comes in that dnsmasq or ISC serves              -> block   dhcp_service_conflict (cannot be told: risk dhcp_service_conflict_unknown;
                                                                              ISC configured there but not running: risk dhcp_service_conflict_inactive)
    a subnet with reservations or leases is not served any more   -> risk    kea_disable (Kea off: EVERY subnet, also a relayed one that no interface
                                                                              address shows) / kea_interface_removed (an interface goes: the subnets of it and,
                                                                              as nothing says where they are served, those without an interface)
    the subnets could not be read while something could stop    -> risk    kea_inventory_unknown, and the warning kea_leases_unknown
    firewall rules 1 -> 0                                         -> risk    kea_fwrules_off
    the address of OPNexus lies in a subnet not served any more   -> risk    dhcp_opnexus_address (cannot be told: dhcp_opnexus_address_unknown)
    the save resets routers/DNS/NTP of automatic subnets          -> warning kea_autocollect_reset, with old -> new
    leases cannot be counted                                      -> warning kea_leases_unknown, and the risks above count as triggered
    1.46 K5, the eleven fields that were left out until then (``general.service_sockets_*``, ``decline_probation_period``, ``dhcp_socket_type``,
    ``compatibility``, ``lexpire.*``; names, types and limits from KeaDhcpv4.xml 1.0.7 of OPNsense 26.7.10, the names also seen live on a lab firewall):
    the socket type becomes ``udp``                               -> risk    kea_socket_udp (clients that have no address yet may not be reached)
    a retry, probation or lease-reclaim number changes             -> warning kea_timing_changed
    a compatibility flag is switched on or off                     -> warning kea_compat_changed

``read`` makes the reads (one place, so a batch memo or a test can replace them); ``assess`` is a pure function of the change and that answer.
Nothing of a lease leaves ``read`` but a count per subnet; no address of a client, no MAC address.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import dhcp_service, isc_source, network_service, opnsense_client
from app.services.network_kinds_core import flatten
from app.services.network_kinds_core import ip as _ip
from app.services.network_kinds_core import network as _network
from app.services.network_kinds_core import risk as _risk
from app.services.opnsense_client import OpnsenseAPIError

ENABLED, INTERFACES, LIFETIME, FWRULES = "general.enabled", "general.interfaces", "general.valid_lifetime", "general.fwrules"
# 1.45 K1: the high availability fields of the same object (`ha` section of KeaDhcpv4.xml, 26.7.10). The rules for them are in ``kea_ha_guard``; the
# peers are a table of their own (kind kea_peer).
HA_ENABLED, HA_NAME, HA_UNACKED = "ha.enabled", "ha.this_server_name", "ha.max_unacked_clients"
HA_FIELDS = (HA_ENABLED, HA_NAME, HA_UNACKED)
# 1.46 K5: the other eleven fields of `general` and `lexpire` (KeaDhcpv4.xml: IntegerField with MinimumValue and no maximum, an empty value = Kea's own default;
# `dhcp_socket_type` OptionField udp|raw, required; `compatibility` a multiple choice of four flags). Still NOT here: `general.manual_config` (read to refuse).
SOCKET_RETRIES, SOCKET_WAIT, DECLINE = "general.service_sockets_max_retries", "general.service_sockets_retry_wait_time", "general.decline_probation_period"
SOCKET_TYPE, COMPAT = "general.dhcp_socket_type", "general.compatibility"
LEXPIRE = ("lexpire.hold_reclaimed_time", "lexpire.reclaim_timer_wait_time", "lexpire.flush_reclaimed_timer_wait_time", "lexpire.max_reclaim_time",
           "lexpire.max_reclaim_leases", "lexpire.unwarned_reclaim_cycles")
# The numbers: field -> smallest value the model takes. The model names no largest one; Kea reads 32-bit numbers (like the lease time), so that is the bound.
NUMBER_MIN: dict[str, int] = {SOCKET_RETRIES: 0, SOCKET_WAIT: 0, DECLINE: 0, **{name: 0 for name in LEXPIRE}, "lexpire.reclaim_timer_wait_time": 1}
SOCKET_TYPES = ("udp", "raw")
COMPAT_FLAGS = ("exclude-first-last-24", "ignore-dhcp-server-identifier", "ignore-rai-link-selection", "lenient-option-parsing")
K5_FIELDS = (SOCKET_RETRIES, SOCKET_WAIT, DECLINE, SOCKET_TYPE, COMPAT, *LEXPIRE)
TIMING_FIELDS = (SOCKET_RETRIES, SOCKET_WAIT, DECLINE, *LEXPIRE)
WHITELIST = {ENABLED, INTERFACES, LIFETIME, FWRULES, *HA_FIELDS, *K5_FIELDS}
HA_NAME_PATTERN = re.compile(r"[0-9a-zA-Z.:\-,_]{0,1024}")      # the Mask of `this_server_name` in the model
MAX_UNACKED = 65535                         # the model: IntegerField 0..65535
MANUAL = "general.manual_config"             # read to refuse, never written
AUTOCOLLECT = (("routers", "option_data.routers"), ("DNS", "option_data.domain_name_servers"), ("NTP", "option_data.ntp_servers"))
MAX_SECONDS = 4294967295                     # Kea's lease times are 32-bit numbers
MAX_SUBNET_READS = 30                        # the subnets whose old routers/DNS/NTP are read one by one (the list rows do not carry NTP)
SHOWN = 5                                    # names in a message
PARALLEL_READS = 8                           # subnets read at the same time


def _ids(text: str) -> set[str]:
    return {part.strip() for part in (text or "").split(",") if part.strip()}


def normalize(values: dict) -> dict:
    """The interface list and the compatibility flags are sets: sorted and without doubles, so that ticking the same ones again in another order is no change (and no restart)."""
    if INTERFACES in values:
        values = {**values, INTERFACES: ",".join(sorted(_ids(values[INTERFACES])))}
    if COMPAT in values:      # a multiple choice is a set, too (the firewall may read it back in its own order)
        values = {**values, COMPAT: ",".join(sorted(_ids(values[COMPAT])))}
    return values


def _on(side: dict) -> bool:
    return side.get(ENABLED, "") == "1"


def _served(side: dict) -> set[str]:
    """The interfaces Kea serves on this side of the change: its list while it is on, nothing while it is off."""
    return _ids(side.get(INTERFACES, "")) if _on(side) else set()


def _removed(before: dict, after: dict) -> set[str]:
    return _served(before) - _served(after)


def _lost(subnets: list[dict], before: dict, after: dict) -> list[dict]:
    """The subnets that are not served any more after the change (each has ``interfaces``: the interfaces it is served on, empty = none is known).
    Kea off: EVERY subnet, whatever its interfaces (a relayed subnet shows no interface address but stops just the same). An interface goes: the subnets
    of it that no remaining interface serves and, because nothing says on which interface it is served, every subnet without a known interface."""
    if not _on(before):
        return []
    if not _on(after):
        return list(subnets)
    if not _removed(before, after):
        return []
    served_before, served_after = _served(before), _served(after)
    return [s for s in subnets if not s["interfaces"] or (set(s["interfaces"]) & served_before and not set(s["interfaces"]) & served_after)]


def _interface_networks(net) -> dict[str, list]:
    """{identifier of the interface: the networks of its addresses}, in the order the firewall lists the addresses; unassigned interfaces have none."""
    out: dict[str, list] = {}
    for iface in net.interfaces:
        if not iface.identifier:
            continue
        for address in iface.addresses:
            try:
                interface = ipaddress.ip_interface(address.address.strip())
            except ValueError:
                continue
            out.setdefault(iface.identifier, []).append(interface)
    return out


def validate(merged: dict, net, touched: set[str] | None) -> None:
    """What the firewall would refuse with a bare 502 after the backup, as a 422 with the field name: a switch is "0" or "1", the lease time is a whole
    number of seconds that fits Kea's 32 bits, the interfaces are interfaces of this firewall. ``touched`` = the fields the change sends (an unrelated
    edit of an object that was already odd is not stopped for it); no verdict on the interfaces when the firewall's list could not be read."""
    def wrong(name: str) -> None:
        raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=name)

    def concerns(name: str) -> bool:
        return touched is None or name in touched

    for name in (ENABLED, FWRULES, HA_ENABLED):
        if concerns(name) and merged.get(name, "") not in ("0", "1"):
            wrong(name)
    unacked = merged.get(HA_UNACKED, "")
    if concerns(HA_UNACKED) and not (unacked.isascii() and unacked.isdecimal() and int(unacked) <= MAX_UNACKED):
        wrong(HA_UNACKED)
    if concerns(HA_NAME) and not HA_NAME_PATTERN.fullmatch(merged.get(HA_NAME, "")):
        wrong(HA_NAME)
    seconds = merged.get(LIFETIME, "")
    if concerns(LIFETIME) and not (seconds.isascii() and seconds.isdecimal() and 1 <= int(seconds) <= MAX_SECONDS):
        wrong(LIFETIME)
    known = {i.identifier for i in net.interfaces if i.identifier}
    if concerns(INTERFACES) and known and not _ids(merged.get(INTERFACES, "")) <= known:
        wrong(INTERFACES)
    # 1.46 K5. An empty number is no value (Kea's own default); anything else is ASCII digits inside the limits of the model and Kea's 32 bits.
    for name, low in NUMBER_MIN.items():
        text = merged.get(name, "")
        if concerns(name) and text and not (text.isascii() and text.isdecimal() and low <= int(text) <= MAX_SECONDS):
            wrong(name)
    if concerns(SOCKET_TYPE) and merged.get(SOCKET_TYPE, "") not in SOCKET_TYPES:
        wrong(SOCKET_TYPE)
    if concerns(COMPAT) and not _ids(merged.get(COMPAT, "")) <= set(COMPAT_FLAGS):
        wrong(COMPAT)


async def _old_values(host: OpnsenseHost, uuid: str, gate: asyncio.Semaphore) -> dict[str, str] | None:
    async with gate:
        try:
            node = await opnsense_client.get_network_item(host, "kea_subnet", uuid)
        except OpnsenseAPIError:
            return None
    flat = flatten("kea_subnet", node)
    return {name: flat.get(path, "") for name, path in AUTOCOLLECT}


async def read(host: OpnsenseHost, fields: dict, *, net=None, fresh: bool = False, own_address, lease_read) -> dict:
    """What ``assess`` needs. ``fields`` = what the change sends (already cleaned). ``own_address`` (async, host -> address or None) and
    ``lease_read`` (async, host, backend, fresh -> (addresses, complete) or None) are the reads the DHCP guard has already (network_kinds_dhcp).
    Keys: manual (bool), own_address (str | None), inventory_unknown (bool: the subnets or reservations of Kea could not be read), subnets [{uuid, text,
    interfaces, reservations, leases (int | None), own (bool | None)}], dnsmasq_exclusive (bool: Kea is switched on while dnsmasq DHCP is active), isc_exclusive (bool: the same for a running ISC), conflicts [{service, interfaces}], conflict_inactive [{service, interfaces}],
    conflict_unknown [service names], reset [{subnet, changes "routers a -> b; ..."}], reset_more (int)."""
    net = net if net is not None else await network_service.get_host_network(host)
    wanted = [MANUAL, ENABLED, INTERFACES, FWRULES]
    current = normalize(flatten("kea_settings", await opnsense_client.get_settings_item(host, "kea_settings", wanted)))
    after = normalize({**current, **fields})
    served_before, served_after = _served(current), _served(after)
    own = await own_address(host)
    networks = _interface_networks(net)
    reservations: dict[str, int] = {}      # the inventory names the subnet of a reservation by its network text, or by its uuid when the row has no text
    for r in net.kea_reservations:
        reservations[r.subnet] = reservations.get(r.subnet, 0) + 1
    unreadable = set(net.unavailable)
    inventory_unknown = bool({"kea_subnets", "kea_reservations"} & unreadable)

    # Which interfaces serve a subnet: the one it is bound to, else every interface with an address inside it. None = no interface is known.
    mapped = []
    for s in net.kea_subnets:
        network = _network(s.subnet) if s.subnet else None
        if network is None:
            continue
        inside = [(name, i.ip) for name, ifaces in networks.items() for i in ifaces if i.ip.version == network.version and i.ip in network]
        interfaces = [s.interface] if s.interface else sorted({name for name, _ in inside})
        mapped.append({"uuid": s.uuid, "text": s.subnet, "network": network, "interfaces": interfaces, "inside": inside,
                       "reservations": reservations.get(s.uuid, 0) + (reservations.get(s.subnet, 0) if s.subnet != s.uuid else 0), "autocollect": s.option_data_autocollect})
    # Only a subnet that loses its service has its leases counted (one throttled read of the lease table).
    lost = _lost(mapped, current, after)
    counted: tuple[list, bool] | None = None
    if lost:
        counted = await lease_read(host, "kea", fresh)
    lost_ids = {m["uuid"] for m in lost}
    subnets = []
    for m in mapped:
        leases = None
        if m["uuid"] in lost_ids and counted is not None:
            found, complete = counted
            leases = sum(1 for ip in found if ip.version == m["network"].version and ip in m["network"])
            leases = leases if (leases or complete) else None
        subnets.append({"uuid": m["uuid"], "text": m["text"], "interfaces": m["interfaces"], "reservations": m["reservations"], "leases": leases,
                        "own": None if own is None else own in m["network"]})

    conflicts, inactive, unknown = [], [], []
    new_interfaces = served_after - served_before
    # LBC-1 (live 1.44): Kea switched ON while dnsmasq hands out addresses. Kea binds <interface address>:67, dnsmasq binds *:67 (the firewall's strictbind
    # setting is not read: the inventory does not expose it, so this blocks regardless of it) - Kea then runs without a socket and answers nothing.
    switching_on = _on(after) and not _on(current)
    exclusive = isc_exclusive = None
    isc_idle: list[str] = []
    isc_read: list = []

    async def isc_config():
        """The ISC section, read once for this preview (the stopped-but-set-up check and the interface check ask for it)."""
        if not isc_read:
            isc_read.append(await isc_source.live(host))
        return isc_read[0]
    if new_interfaces or switching_on:
        # LE-2 (live 1.44): switching Kea on is decided by what runs NOW; a service switched off a moment ago stayed a block for five minutes (the cache)
        services = await dhcp_service.detect(host, fresh=fresh or switching_on)
        dnsmasq = services.dnsmasq
        if switching_on:
            if dnsmasq.enabled is True:
                exclusive = True
            elif dnsmasq.enabled is None:
                unknown.append("dnsmasq")
            # LD-1 (live 1.44): ISC dhcpd binds *:67 on every address, whatever interface it serves: Kea gets no socket while it runs anywhere.
            if services.isc.enabled is True:
                isc_exclusive = True
            elif services.isc.enabled is None:
                unknown.append("ISC")
            elif services.isc.installed is True:       # installed, not running: stopped by hand or crashed, but set up - it binds *:67 when it starts again
                config, _ = await isc_config()
                if config is None:
                    unknown.append("ISC")
                else:
                    isc_idle = _idle_of(config)
    if new_interfaces:
        if dnsmasq.enabled is True:
            clash = new_interfaces & set(dnsmasq.interfaces)
            # A range on "Any" interface (no interface ticked) serves the network its addresses lie in: it clashes with every new interface of that network.
            if "dhcp_ranges" in unreadable:
                unknown.append("dnsmasq")
            any_ranges = False
            for r in net.dhcp_ranges:
                if r.interface.strip():
                    continue
                start = _ip(r.start_addr)
                if start is None:
                    if "dnsmasq" not in unknown:
                        unknown.append("dnsmasq")
                    continue
                if start.version != 4:
                    continue       # a DHCPv6 range has nothing to do with Kea's DHCPv4
                any_ranges = True
                clash |= {name for name in new_interfaces if any(start in i.network for i in networks.get(name, []))}
            # A new interface without an address OPNexus knows cannot be placed against an "Any" range: not silent.
            if any_ranges and "dnsmasq" not in unknown and any(not networks.get(name) for name in new_interfaces):
                unknown.append("dnsmasq")
            if clash:
                conflicts.append({"service": "dnsmasq", "interfaces": sorted(clash)})
        elif dnsmasq.enabled is None:
            unknown.append("dnsmasq")
        isc = services.isc
        if isc.installed is not False:       # not installed = nothing to ask; installed (running or not): its configuration says where it hands out addresses
            config, _ = await isc_config()
            if config is None:
                unknown.append("ISC")
            else:
                clash = sorted({i.if_ for i in config.interfaces if i.enabled and i.if_ in new_interfaces})
                if clash and isc.enabled is True:
                    conflicts.append({"service": "ISC", "interfaces": clash})
                elif clash and isc.enabled is False:      # configured there but not running: nothing answers today, a start later would be a second server
                    inactive.append({"service": "ISC", "interfaces": clash})
                elif clash:      # an enabled ISC interface while it is not known whether the service runs: ask, do not block
                    unknown.append("ISC")

    # F-5: every save of dhcpv4/set puts the first interface address that lies in the subnet into routers, DNS and NTP of an automatic subnet.
    candidates = [m for m in mapped if m["autocollect"] is True and [ip for _, ip in m["inside"] if not ip.is_loopback]]
    gate = asyncio.Semaphore(PARALLEL_READS)
    olds = await asyncio.gather(*(_old_values(host, m["uuid"], gate) for m in candidates[:MAX_SUBNET_READS]))
    reset = []
    for m, old in zip(candidates, olds):
        new = str(next(ip for _, ip in m["inside"] if not ip.is_loopback))
        if old is None:
            reset.append({"subnet": m["text"], "changes": f"? -> {new}"})
            continue
        moved = [f"{label} {old[label] or '-'} -> {new}" for label, _ in AUTOCOLLECT if old[label] != new]
        if moved:
            reset.append({"subnet": m["text"], "changes": "; ".join(moved)})
    return {"manual": current.get(MANUAL, "") == "1", "own_address": str(own) if own is not None else None, "inventory_unknown": inventory_unknown,
            "subnets": subnets, "dnsmasq_exclusive": exclusive is True, "isc_exclusive": isc_exclusive is True, "isc_idle": isc_idle, "conflicts": conflicts, "conflict_inactive": inactive, "conflict_unknown": list(dict.fromkeys(unknown)), "reset": reset,
            "reset_more": max(0, len(candidates) - MAX_SUBNET_READS)}


async def isc_idle_interfaces(host: OpnsenseHost) -> list[str] | None:
    """The interfaces ISC dhcpd is set up for in the configuration (enabled there) while the service does not run: ``[]`` when there are none, None when
    the configuration could not be read. G4 fix (M-3): a dhcpd that is stopped but enabled binds UDP *:67 on every address when it starts (a reboot, the
    service page), so Kea or a dnsmasq range that comes up next to it is deaf from then on: the any-interface rule (LD-1) must not look at "running" only."""
    config, _status = await isc_source.live(host)
    return None if config is None else _idle_of(config)


def _idle_of(config) -> list[str]:
    """The interfaces where a started dhcpd would serve: its checkbox is on there AND the interface itself is switched on. There is no global switch for ISC
    (the plugin's `dhcpd_dhcpv4_enabled()` is "some interface has the checkbox"; UNCHECKED live), so "ISC is set up nowhere" is exactly this list being empty:
    the checkbox of an interface that is switched off does nothing (`dhcpd_dhcp4_configure()` skips what `get_configured_interface_with_descr()` does not list),
    and a stopped ISC with only such checkboxes is no risk for Kea or dnsmasq (H5 c)."""
    return sorted({i.if_ for i in config.interfaces if i.enabled and i.if_ and not i.iface_off})


def _names(items: list[str], more: int = 0) -> str:
    """The first ``SHOWN`` names, and how many more there are (``more`` = names that were not even read)."""
    rest = max(0, len(items) - SHOWN) + more
    return ", ".join(items[:SHOWN]) + (f" (+{rest})" if rest else "")


def _assess_k5(before: dict, after: dict, risks: list, warnings: list) -> None:
    """The verdicts for the 1.46 K5 fields; they need nothing but the two sides of the change."""
    if after.get(SOCKET_TYPE, "") == "udp" and before.get(SOCKET_TYPE, "") != "udp":
        # Kea's own manual: `raw` sockets answer clients that have no address yet; with `udp` the server only reaches clients it can address by IP (UNCHECKED live)
        risks.append(_risk("kea_socket_udp"))
    moved = [name for name in TIMING_FIELDS if name in after and before.get(name, "") != after[name]]
    if moved:
        warnings.append(_risk("kea_timing_changed", count=len(moved)))
    if COMPAT in after and _ids(before.get(COMPAT, "")) != _ids(after[COMPAT]):
        flags = sorted(_ids(before.get(COMPAT, "")) ^ _ids(after[COMPAT]))
        warnings.append(_risk("kea_compat_changed", flags=", ".join(flags)))


def assess(before: dict, after: dict, ctx: dict | None, risks: list, warnings: list, blocks: list) -> None:
    """The verdicts of plan 6.4 for a change of the Kea settings (``before``/``after`` hold the whitelisted dotted paths). No ``ctx`` = nothing was
    read: no verdict (the preview always reads)."""
    if not ctx:
        return
    _assess_k5(before, after, risks, warnings)
    if ctx["manual"]:
        blocks.append(_risk("kea_manual_config"))
    if ctx.get("dnsmasq_exclusive") and not any(c["service"] == "dnsmasq" for c in ctx["conflicts"]):
        blocks.append(_risk("kea_blocked_by_dnsmasq"))       # the interface conflict below says more when it applies: not both for the same cause
    if ctx.get("isc_exclusive") and not any(c["service"] == "ISC" for c in ctx["conflicts"]):
        blocks.append(_risk("kea_blocked_by_isc"))           # same rule: an ISC on the very interface of Kea is `dhcp_service_conflict`, not two blocks
    if ctx.get("isc_idle") and not any(c["service"] == "ISC" for c in ctx["conflicts"] + ctx.get("conflict_inactive", [])):
        risks.append(_risk("dhcp_isc_configured_inactive", service="Kea", interfaces=_names(ctx["isc_idle"])))     # one risk for the same cause: the interface risks below say more
    for clash in ctx["conflicts"]:
        blocks.append(_risk("dhcp_service_conflict", service=clash["service"], interfaces=", ".join(clash["interfaces"])))
    for clash in ctx.get("conflict_inactive", []):
        risks.append(_risk("dhcp_service_conflict_inactive", service=clash["service"], interfaces=", ".join(clash["interfaces"])))
    if ctx["conflict_unknown"]:
        risks.append(_risk("dhcp_service_conflict_unknown", services=", ".join(ctx["conflict_unknown"])))
    lost = _lost(ctx["subnets"], before, after)
    if ctx.get("inventory_unknown") and (_on(before) and (not _on(after) or _removed(before, after))):
        # The subnets or reservations could not be read, so nobody can say that nothing stops: the strict side (like leases that cannot be counted).
        risks.append(_risk("kea_inventory_unknown"))
        warnings.append(_risk("kea_leases_unknown"))
        risks.append(_risk("dhcp_opnexus_address_unknown"))      # nor can anybody say that the address OPNexus uses is not in one of the networks that stop
    # A subnet whose leases could not be counted counts as one that has leases (the strict side).
    hit = [s for s in lost if s["reservations"] > 0 or s["leases"] is None or s["leases"] > 0]
    if hit:
        code = "kea_disable" if not _on(after) else "kea_interface_removed"
        risks.append(_risk(code, count=len(hit), subnets=_names([s["text"] for s in hit])))
        if any(s["leases"] is None for s in hit) and not any(w["code"] == "kea_leases_unknown" for w in warnings):
            warnings.append(_risk("kea_leases_unknown"))
    if before.get(FWRULES, "") == "1" and after.get(FWRULES, "") == "0":
        risks.append(_risk("kea_fwrules_off"))
    if lost:
        if any(s["own"] is None for s in lost):
            if not any(r["code"] == "dhcp_opnexus_address_unknown" for r in risks):
                risks.append(_risk("dhcp_opnexus_address_unknown"))
        else:
            mine = [s for s in lost if s["own"]]
            if mine:
                risks.append(_risk("dhcp_opnexus_address", address=ctx["own_address"]))
    if ctx["reset"] or ctx["reset_more"]:
        extra = ctx["reset_more"]
        warnings.append(_risk("kea_autocollect_reset", count=len(ctx["reset"]) + extra,
                              subnets=_names([f"{r['subnet']}: {r['changes']}" for r in ctx["reset"]], extra).strip()))
