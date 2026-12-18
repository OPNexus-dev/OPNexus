"""The DHCP relay kinds of the network change flow (1.46 V3a): the relays (`dhcrelay_relay`) and their destinations (`dhcrelay_dest`).

What the firewall does (opnsense/core 26.7.10; `DHCRelay.xml`, `DHCRelay.php`, `DHCRelay/Api/SettingsController.php`, `plugins.inc.d/dhcrelay.inc`):
a relay is one row of `relays` (enabled, interface, destination, agent_info, circuit_id, remote_id, carp_depend_on); a destination is one row of `destinations`
(name, server = a list of addresses of ONE family). Each enabled relay becomes a daemon `dhcrelay -i <device> <servers>` (IPv4) or `dhcrelay6` (IPv6, which needs a
route to the server); with `carp_depend_on` it runs only while that CARP address is MASTER. A relay on an interface without an address of the family is skipped
without a word (only a log line). The model refuses two destinations of different families in one destination and a second destination of the same family on
one interface. Nothing in OPNsense checks whether a local DHCP server runs on the relay's interface (checked in the models of Kea and dnsmasq: no such rule).

What this module adds, as the change flow's two hooks (`read` for the preview, the pure `assess` for the verdict), in the order of the plan 1.46 V3a (4.5):

  422   a destination `server` that is no list of plain addresses; a text field with a blank (the model's StrictTextField); an id that is none
  block dhcrelay_dest_missing          (live fix F5) the destination a relay names (new relay, or the destination changes) is none of the firewall's destinations: the model's
                                       select refuses it only when it is applied ("Option [] not in list.", live test A). The list is the one this module reads anyway.
  block dhcrelay_v6_not_yet            an IPv6 destination or a relay that uses one: written only as delete or switch-off (decision: IPv6 relays wait for 1.47)
  block dhcrelay_one_dest_per_family   a second IPv4 destination on the same interface (the model refuses it; said before the write)
  block dhcrelay_local_server          D9: an enabled relay on an interface that Kea, a dnsmasq range or ISC DHCP serves (two answers to one request, port 67)
  risk  dhcrelay_local_server_idle     ISC is set up on the interface but does not run now (it takes the port again when it starts)
  risk  dhcrelay_local_server_unknown  one of the three could not be read: not "no"
  risk  dhcrelay_port_conflict_dnsmasq dnsmasq DHCP is on (elsewhere) without strict bind: dnsmasq holds *:67 (documented, `dhcrelay.rst`; live 1.46 H: with the relay running dnsmasq refused to start, "Address already in use")
  risk  dhcrelay_opnexus_network       OPNexus's own address lies in the network of the relay's interface
  warn  dhcrelay_cluster_no_carp       the firewall is in a cluster and the relay does not depend on a CARP address: both nodes relay
  warn  dhcrelay_dest_no_subnet        the destination is a firewall OPNexus manages, its Kea has subnets, none of them holds the relay interface's address
  warn  dhcrelay_dest_used_by          a destination's addresses change while relays use it
  warn  dhcrelay_delete_off_first      (live fix F-C1) a relay that is switched on is deleted: OPNexus switches it off first (see `off_first`)
  The block of the HA sync receiver (`dhcrelay_ha_sync_target`) is raised by `network_kinds_dhcp.assess_dhcp` (one table for Kea and the relay).

UNCHECKED live (list "to check live" of 1.46 V3a): the answers of add/set/del on a firewall that has relays (the lab has none), the spelling `search_relay` for a
narrow API user, the real behaviour of dnsmasq `*:67` against dhcrelay, the dhcrelay status column. Nothing here is read from or sent to a client.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import isc_source, kea_settings_guard, opnsense_client
from app.services.network_kinds_core import flatten, risk
from app.services.opnsense_client import OpnsenseAPIError

RELAY = "dhcrelay_relay"
DEST = "dhcrelay_dest"
KINDS = (RELAY, DEST)
RELAY_FIELDS = {"enabled", "interface", "destination", "agent_info", "circuit_id", "remote_id", "carp_depend_on"}
DEST_FIELDS = {"name", "server"}
_ID = re.compile(r"[A-Za-z0-9_.-]{1,64}")                 # an interface identifier (lan, opt1) or the uuid of a destination
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_SPACE = re.compile(r"\s")
SERVERS_MAX = 8                      # addresses in one destination: far more than any relay uses, and the daemon's command line stays short
SUBNET_READ_SECONDS = 4              # the Kea subnets of ONE other firewall


def servers(text: str) -> list[str]:
    """The addresses of a destination's `server` field (comma separated, blanks around them ignored); empty entries are dropped."""
    return [part.strip() for part in (text or "").split(",") if part.strip()]


def family(text: str) -> str | None:
    """"inet" or "inet6" the way the firewall tells them apart (`dhcrelay.inc`: a "." in the list = IPv4, else IPv6); None for an empty list, "mixed" when both
    characters occur (the model refuses it)."""
    has4, has6 = "." in (text or ""), ":" in (text or "")
    if has4 and has6:
        return "mixed"
    return "inet" if has4 else "inet6" if has6 else None


def check_fields(kind: str, fields: dict[str, str]) -> None:
    """A 422 with the field name for what the firewall would refuse with a bare error, or what would end up on a command line: the addresses of a destination
    (plain IP addresses, no network, no zone), the blanks the model's StrictTextField forbids, the ids of the references and the two switches."""
    if kind == DEST and fields.get("server"):
        found = servers(fields["server"])
        if not found or len(found) > SERVERS_MAX:
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field="server")
        for part in found:
            if "%" in part or "/" in part or any(c.isspace() for c in part):
                raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field="server")
            try:
                ipaddress.ip_address(part)
            except ValueError:
                raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field="server") from None
    if kind != RELAY:
        return
    for name in ("circuit_id", "remote_id"):
        if _SPACE.search(fields.get(name, "")):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=name)
    for name in ("interface", "destination"):
        if fields.get(name) and not _ID.fullmatch(fields[name]):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=name)
    if fields.get("carp_depend_on") and not _UUID.fullmatch(fields["carp_depend_on"]):
        raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field="carp_depend_on")
    for name in ("enabled", "agent_info"):
        if name in fields and fields[name] not in ("0", "1"):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=name)


def _rows(rows) -> list[dict]:
    return [r for r in rows if isinstance(r, dict)]


async def _read_dests(host: OpnsenseHost) -> dict[str, dict] | None:
    try:
        return {str(r.get("uuid")): {"name": str(r.get("name", "")), "server": str(r.get("server", ""))} for r in _rows(await opnsense_client.search_network_objects(host, DEST))
                if r.get("uuid")}
    except OpnsenseAPIError:
        return None


async def _read_relays(host: OpnsenseHost) -> list[dict] | None:
    try:
        return [{"uuid": str(r.get("uuid")), "interface": str(r.get("interface", "")), "destination": str(r.get("destination", "")), "enabled": str(r.get("enabled", ""))}
                for r in _rows(await opnsense_client.search_network_objects(host, RELAY)) if r.get("uuid")]
    except OpnsenseAPIError:
        return None


def _dnsmasq_serves(interface: str, services, net, networks: dict) -> bool:
    """Whether a dnsmasq DHCP range serves ``interface``: a range that names it, or a range without an interface ("any") whose first address lies in a network of
    it (the same reading as `kea_settings_guard`)."""
    if interface in services.dnsmasq.interfaces:
        return True
    mine = networks.get(interface, [])
    for r in net.dhcp_ranges:
        if r.interface.strip():
            continue
        try:
            start = ipaddress.ip_address(r.start_addr.strip())
        except ValueError:
            continue
        if start.version == 4 and any(start in i.network for i in mine):
            return True
    return False


async def _local_servers(host: OpnsenseHost, interface: str, services, net, networks: dict) -> dict:
    """{"serving": [names], "idle": [names], "unknown": [names]} of the local DHCP servers on ``interface`` (D9). Kea and dnsmasq are judged by their service state and
    their interface lists, ISC by its section of the configuration (one download, shared with the other guards)."""
    serving: list[str] = []
    idle: list[str] = []
    unknown: list[str] = []
    kea = services.kea
    if kea.enabled is True and interface in kea.interfaces:
        serving.append("Kea")
    elif kea.enabled is None:
        unknown.append("Kea")
    dnsmasq = services.dnsmasq
    if dnsmasq.enabled is True and _dnsmasq_serves(interface, services, net, networks):
        serving.append("dnsmasq")
    elif dnsmasq.enabled is None or (dnsmasq.enabled is True and "dhcp_ranges" in net.unavailable):
        unknown.append("dnsmasq")
    isc = services.isc
    if isc.installed is not False:
        config, _status = await isc_source.live(host)
        if config is None:
            unknown.append("ISC")
        else:
            set_up = interface in {i.if_ for i in config.interfaces if i.enabled and i.if_ and not i.iface_off}
            if set_up and isc.enabled is True:
                serving.append("ISC")
            elif set_up and isc.enabled is False:
                idle.append("ISC")
            elif set_up:
                unknown.append("ISC")
    return {"serving": serving, "idle": idle, "unknown": list(dict.fromkeys(unknown))}


async def _strict_bind(host: OpnsenseHost) -> bool | None:
    """dnsmasq's `strictbind`; None when it cannot be read (no verdict)."""
    try:
        node = (await opnsense_client.dnsmasq_settings(host)).get("dnsmasq")
    except OpnsenseAPIError:
        return None
    value = node.get("strictbind") if isinstance(node, dict) else None
    return None if value is None else str(value) == "1"


def _matching(destination: str, managed: list[tuple[str, set]]) -> list[str]:
    """The names of the firewalls OPNexus manages that one of the destination's addresses belongs to."""
    wanted = {ip for ip in (_ip(p) for p in servers(destination)) if ip is not None}
    return [name for name, addrs in managed if wanted & set(addrs)]


def _ip(text: str):
    try:
        return ipaddress.ip_address(text.strip())
    except ValueError:
        return None


async def read(db: AsyncSession, host: OpnsenseHost, kind: str, action: str, uuid: str | None, fields: dict, before: dict | None, *, net, services, own,
               managed: list[tuple[str, set]]) -> dict:
    """What ``assess`` needs, for a change of ``kind``. ``services``: the DHCP services of the firewall right now (`dhcp_service.detect`, fresh); ``own``: the address
    OPNexus reaches the firewall from (or None); ``managed``: [(name, addresses)] of the other firewalls (their Kea subnets are read for the destination check).
    Keys: uuid, dests ({uuid: {name, server}} or None), relays ([{uuid, interface, destination, enabled}] or None), local
    ({serving, idle, unknown}), strict_bind (bool | None), own_in_network (bool), clustered, no_subnet ([firewall names])."""
    context: dict = {"uuid": uuid, "dests": None, "relays": None, "local": None, "strict_bind": None, "own_in_network": False, "clustered": bool(host.cluster_name),
                     "no_subnet": []}
    if action == "del" and kind == RELAY:
        return context          # taking a relay away needs no judgement of its surroundings
    context["dests"], context["relays"] = await asyncio.gather(_read_dests(host), _read_relays(host))
    if kind != RELAY:
        return context
    after = {**(before or {}), **fields}
    interface = after.get("interface", "")
    networks = kea_settings_guard._interface_networks(net)
    mine = networks.get(interface, [])
    active = after.get("enabled", "1") == "1" and (action == "add" or any(f in fields for f in ("enabled", "interface", "destination")))
    if active and interface:
        context["local"] = await _local_servers(host, interface, services, net, networks)
        if services.dnsmasq.enabled is True and "dnsmasq" not in context["local"]["serving"]:
            context["strict_bind"] = await _strict_bind(host)      # dnsmasq DHCP runs elsewhere on this firewall: does it bind only its own interfaces?
        context["own_in_network"] = own is not None and any(own in i.network for i in mine if i.ip.version == own.version)
        dest = (context["dests"] or {}).get(after.get("destination", ""))
        if dest is not None and family(dest["server"]) == "inet":
            for name in _matching(dest["server"], managed)[:3]:
                other = await db.scalar(select(OpnsenseHost).where(OpnsenseHost.name == name))
                if other is None:
                    continue
                try:
                    rows = _rows((await asyncio.wait_for(opnsense_client.search_kea_subnets(other), SUBNET_READ_SECONDS)).get("rows", []))
                except (OpnsenseAPIError, asyncio.TimeoutError):
                    continue
                nets = [n for n in (_net(str(r.get("subnet", ""))) for r in rows) if n is not None and n.version == 4]
                # Kea picks the subnet by the relay's address (giaddr = the address of the relay's interface): none of its subnets holds it, no client gets an address.
                if nets and not any(i.ip in n for i in mine if i.ip.version == 4 for n in nets):
                    context["no_subnet"].append(name)
    return context


def _net(text: str):
    try:
        return ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None


async def state(host: OpnsenseHost) -> str:
    """The state of the relays of a firewall: "disabled" (none is switched on), "stopped" (a relay that is switched on and does not depend on a CARP address is not
    running: the search row's `status` is `red`; a relay the firewall does not list as a service is `grey`: not a verdict), "running", or "unknown" (the list cannot be read).
    A relay that depends on a CARP address runs on the MASTER only, so a red one is not a failure on the other node; one object read per red row says which it is."""
    try:
        rows = _rows(await opnsense_client.search_network_objects(host, RELAY))
    except OpnsenseAPIError:
        return "unknown"
    on = [r for r in rows if str(r.get("enabled")) == "1"]
    if not on:
        return "disabled"
    for row in (r for r in on if str(r.get("status")) == "red" and r.get("uuid")):
        try:
            node = flatten(RELAY, await opnsense_client.get_network_item(host, RELAY, str(row["uuid"])))
        except OpnsenseAPIError:
            return "unknown"
        if not node.get("carp_depend_on"):
            return "stopped"
    return "running"


async def stopped(host: OpnsenseHost) -> bool | None:
    """After an apply: True when ``state`` says "stopped", False when it says anything else but "unknown", None when it cannot be told."""
    found = await state(host)
    return None if found == "unknown" else found == "stopped"


def off_first(kind: str, action: str, before: dict) -> bool:
    """Whether deleting this object needs the relay switched off first. Live test 1.46 (C, F-C1): OPNsense 26.7.10 stops a `dhcrelay` daemon only for relays that are
    still in the configuration (`dhcrelay.inc`, `dhcrelay_configure_id`: `killbypid` runs per remaining row), so a relay that is deleted while it is on keeps
    relaying until the service or the firewall restarts, and the read-back (the row is gone) would call that verified. Switched off first, the same apply stops it
    (measured: the process ended at the switch-off, nothing stayed). A relay that is off already, or one whose state is not known, needs the step only when it is not "0"."""
    return kind == RELAY and action == "del" and before.get("enabled") != "0"


def _disable_only(action: str, before: dict, after: dict, sent: set[str]) -> bool:
    """A change of a relay that only switches it off: allowed even while the relay is an IPv6 one (nothing starts, nothing is written that is not understood)."""
    return action == "set" and sent <= {"enabled"} and after.get("enabled") == "0"


def assess(kind: str, action: str, before: dict, after: dict, ctx: dict | None, sent: set[str], risks: list, warnings: list, blocks: list) -> None:
    """The verdict on a change of one of the two kinds (pure; ``ctx`` is what ``read`` returned, None = nothing was read: no verdict)."""
    if kind not in KINDS or ctx is None:
        return
    dests = ctx.get("dests")
    if kind == DEST:
        text = after.get("server", "")
        if action != "del" and family(text) in ("inet6", "mixed") and (action == "add" or "server" in sent):
            blocks.append(risk("dhcrelay_v6_not_yet"))
        if action == "set" and "server" in sent and before.get("server", "") != text and ctx.get("relays") is not None:
            users = [r for r in ctx["relays"] if r["destination"] == (ctx.get("uuid") or "")]
            if users:
                warnings.append(risk("dhcrelay_dest_used_by", count=len(users)))
        return
    # a relay
    if action == "del":
        if off_first(kind, action, before):
            warnings.append(risk("dhcrelay_delete_off_first"))
        return
    destination = (dests or {}).get(after.get("destination", ""))
    wanted = after.get("destination", "").strip()
    if wanted and dests is not None and wanted not in dests and (action == "add" or "destination" in sent):
        blocks.append(risk("dhcrelay_dest_missing"))
    fam = family(destination["server"]) if destination else None
    if fam in ("inet6", "mixed") and not _disable_only(action, before, after, sent):
        blocks.append(risk("dhcrelay_v6_not_yet"))
    interface = after.get("interface", "")
    if fam == "inet" and interface and ctx.get("relays") is not None and dests is not None:
        # The model counts every relay of the interface, switched on or not.
        others = [r for r in ctx["relays"] if r["interface"] == interface and r["uuid"] != (ctx.get("uuid") or "")
                  and family((dests.get(r["destination"]) or {}).get("server", "")) == "inet"]
        if others and (action == "add" or any(f in sent for f in ("interface", "destination"))):
            blocks.append(risk("dhcrelay_one_dest_per_family", interface=interface))
    local = ctx.get("local")
    if local is not None:
        if local["serving"]:
            blocks.append(risk("dhcrelay_local_server", interface=interface, servers=", ".join(local["serving"])))
        if local["idle"]:
            risks.append(risk("dhcrelay_local_server_idle", interface=interface, servers=", ".join(local["idle"])))
        if local["unknown"]:
            risks.append(risk("dhcrelay_local_server_unknown", interface=interface, servers=", ".join(local["unknown"])))
        if ctx.get("strict_bind") is False:
            risks.append(risk("dhcrelay_port_conflict_dnsmasq"))
        if ctx.get("own_in_network"):
            risks.append(risk("dhcrelay_opnexus_network", interface=interface))
        if ctx.get("clustered") and not after.get("carp_depend_on"):
            warnings.append(risk("dhcrelay_cluster_no_carp"))
        for name in ctx.get("no_subnet") or []:
            warnings.append(risk("dhcrelay_dest_no_subnet", host=name, interface=interface))
