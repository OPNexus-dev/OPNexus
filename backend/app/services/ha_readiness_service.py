"""Read-only view of the OPNsense-own high availability (pfsync + CARP + config sync) of one cluster.

Part 1 of the HA setup assistant: it only reads. What it reads and why (opnsense/core, verified in the source and
live on 26.7.x test firewalls):

  core/hasync/get                 pfsync interface + peer, config-sync target/user/items (Core/Api/HasyncController)
  core/firmware/info              product_version - both nodes should run the same release
  interfaces/overview/interfacesInfo  addresses per interface (the sync interface needs a static address on each node)
  interfaces/vip_settings/searchItem  CARP VIPs; a CARP VIP is only meaningful with the same vhid on both nodes
  diagnostics/interface/get_vip_status  CARP role per node (via host_status_service)

The sync password comes back from `hasync/get` and is deliberately dropped here ("password_set" only).
"""
import asyncio
import ipaddress
import logging
import time

from app.models.host import OpnsenseHost
from app.schemas.ha_readiness import ClusterHa, HaCheck, HaNode
from app.services import opnsense_client
from app.services.host_status_service import get_statuses
from app.services.network_service import _addresses, _rows, _text
from app.services.opnsense_client import OpnsenseAPIError

logger = logging.getLogger(__name__)

# What the XMLRPC sync would overwrite on the backup, while OPNexus pushes these per node.
_SYNC_ITEMS_THAT_COLLIDE = {"rules", "nat", "aliases"}


def _selected(value) -> list[str]:
    """OPNsense returns select fields as {key: {value, selected}}; plain fields as strings."""
    if isinstance(value, dict):
        return [k for k, v in value.items() if isinstance(v, dict) and v.get("selected") in (1, "1", True)]
    if isinstance(value, str) and value:
        return [v for v in value.split(",") if v]
    return []


def _single(value) -> str | None:
    picked = [v for v in _selected(value) if v != ""]
    return picked[0] if picked else None


def _text_or_none(value) -> str | None:
    text = _text(value).strip()
    return text or None


# `core/firmware/info` asks the package mirror and can take far longer than the other reads (live: ~10 s, then nothing, on a firewall that cannot reach it), so it
# must not decide how long this page takes: it gets a short read limit, and what it answered (or that it did not) is remembered for a minute per firewall.
# An answer that did not come shows as "unknown" (``unavailable``), never as a guessed version.
FIRMWARE_READ_TIMEOUT = 4.0
FIRMWARE_CACHE_SECONDS = 60.0
_firmware_cache: dict[str, tuple[float, str, str | None, bool]] = {}      # host id -> (time read, host name, product_version or None, answered)


def forget_firmware(host_id) -> None:
    _firmware_cache.pop(str(host_id), None)


async def _firmware_version(host: OpnsenseHost) -> tuple[str | None, bool]:
    """``(product version or None, answered)``: ``answered`` is False when the firewall did not answer in time (or refused); the version is then unknown. Raises nothing."""
    key = str(host.id)
    hit = _firmware_cache.get(key)
    if hit is not None and hit[1] == host.name and time.monotonic() - hit[0] < FIRMWARE_CACHE_SECONDS:
        return hit[2], hit[3]
    version: str | None = None
    answered = True
    try:
        info = await opnsense_client.get_firmware_info(host, read_timeout=FIRMWARE_READ_TIMEOUT)
        version = _text_or_none(info.get("product_version")) if isinstance(info, dict) else None
    except OpnsenseAPIError:
        answered = False
    if len(_firmware_cache) > 1000:
        _firmware_cache.clear()
    _firmware_cache[key] = (time.monotonic(), host.name, version, answered)
    return version, answered


async def _optional(name: str, call, unavailable: list[str]):
    try:
        return await call
    except OpnsenseAPIError:
        unavailable.append(name)
        return None


async def _read_node(host: OpnsenseHost, status: dict) -> HaNode:
    if status.get("status") != "online":
        return HaNode(host_id=str(host.id), host_name=host.name, reachable=False)
    unavailable: list[str] = []
    hasync, (firmware, firmware_answered), info, vips = await asyncio.gather(
        _optional("hasync", opnsense_client.get_hasync(host), unavailable),
        _firmware_version(host),
        _optional("interfaces", opnsense_client.get_interfaces_info(host), unavailable),
        _optional("vips", opnsense_client.search_vips(host), unavailable),
    )
    if not firmware_answered:
        unavailable.append("firmware")
    node = (hasync or {}).get("hasync") if isinstance(hasync, dict) else None
    node = node if isinstance(node, dict) else {}
    interfaces: dict[str, list[str]] = {}
    for row in _rows(info):
        identifier = _text(row.get("identifier"))
        if identifier and identifier != "lo0":  # loopback is on every firewall and says nothing about the pair
            interfaces[identifier] = [a.address for a in _addresses(row) if not a.vhid]
    return HaNode(
        host_id=str(host.id),
        host_name=host.name,
        reachable=True,
        role=status.get("carp_status"),
        firmware=firmware,
        pfsync_interface=_single(node.get("pfsyncinterface")),
        pfsync_peer_ip=_text_or_none(node.get("pfsyncpeerip")),
        pfsync_version=_single(node.get("pfsyncversion")),
        config_sync_target=_text_or_none(node.get("synchronizetoip")),
        config_sync_user=_text_or_none(node.get("username")),
        config_sync_password_set=bool(_text_or_none(node.get("password"))),
        sync_items=sorted(_selected(node.get("syncitems"))),
        interfaces=interfaces,
        # Picked by name: the VIP rows carry the CARP password.
        carp_vips=[
            {"interface": _text(r.get("interface")), "address": _text(r.get("address") or r.get("subnet")),
             "vhid": _text(r.get("vhid")), "advskew": _text(r.get("advskew"))}
            for r in _rows(vips) if _text(r.get("mode")) == "carp"
        ],
        unavailable=sorted(unavailable),
    )


def _ip(address: str):
    address = address.split("%")[0]  # an IPv6 scope ("fe80::1%vtnet0") is not part of the address
    try:
        return ipaddress.ip_interface(address).ip
    except ValueError:
        try:
            return ipaddress.ip_address(address)
        except ValueError:
            return None


def _node_has_pfsync(node: HaNode) -> bool:
    return bool(node.pfsync_interface)


def evaluate(nodes: list[HaNode]) -> tuple[str, bool, list[HaCheck]]:
    """Pure function over the read data: (state, ready_for_setup, checks). Kept free of I/O so it is easy to test."""
    checks: list[HaCheck] = []
    reachable = [n for n in nodes if n.reachable]

    for n in nodes:
        if not n.reachable:
            checks.append(HaCheck(code="node_unreachable", level="block", params={"host": n.host_name}))
        elif n.unavailable:
            checks.append(HaCheck(code="node_incomplete", level="warn",
                                  params={"host": n.host_name, "parts": ", ".join(n.unavailable)}))

    if len(nodes) < 2:
        checks.append(HaCheck(code="needs_two_nodes", level="block", params={"count": str(len(nodes))}))
    elif len(nodes) > 2:
        # CARP/pfsync work with more members, but the setup assistant is built around a pair.
        checks.append(HaCheck(code="more_than_two_nodes", level="warn", params={"count": str(len(nodes))}))

    if len(reachable) >= 2:
        versions = {n.firmware for n in reachable if n.firmware}
        if len(versions) > 1:
            checks.append(HaCheck(code="firmware_differs", level="warn",
                                  params={"versions": ", ".join(sorted(versions))}))
        elif versions and all(n.firmware for n in reachable):  # one unreadable version is no "same" (live: core/firmware/info hangs on a stuck node)
            checks.append(HaCheck(code="firmware_same", level="ok", params={"version": next(iter(versions))}))

        common = set.intersection(*(set(n.interfaces) for n in reachable))
        missing = sorted(set.union(*(set(n.interfaces) for n in reachable)) - common)
        if missing:
            checks.append(HaCheck(code="interfaces_differ", level="block", params={"interfaces": ", ".join(missing)}))
        else:
            checks.append(HaCheck(code="interfaces_match", level="ok"))

    configured = [n for n in reachable if _node_has_pfsync(n)]
    if configured:
        for n in configured:
            addresses = n.interfaces.get(n.pfsync_interface or "", [])
            if not addresses:
                checks.append(HaCheck(code="sync_interface_no_address", level="block",
                                      params={"host": n.host_name, "interface": n.pfsync_interface or ""}))
        interfaces = {n.pfsync_interface for n in configured}
        if len(interfaces) > 1:
            checks.append(HaCheck(code="sync_interface_differs", level="warn",
                                  params={"interfaces": ", ".join(sorted(i or "" for i in interfaces))}))
        if len(reachable) >= 2:
            for n in configured:
                peer = _ip(n.pfsync_peer_ip) if n.pfsync_peer_ip else None
                if peer is None:
                    continue  # no peer set = directed multicast; valid
                others = [o for o in reachable if o is not n]
                owned = {_ip(a) for o in others for addrs in o.interfaces.values() for a in addrs}
                if peer not in owned:
                    checks.append(HaCheck(code="peer_ip_unknown", level="warn",
                                          params={"host": n.host_name, "peer": str(peer)}))
    if len(reachable) >= 2 and len(configured) < len(reachable):
        pending = [n.host_name for n in reachable if not _node_has_pfsync(n)]
        checks.append(HaCheck(code="pfsync_missing", level="info" if not configured else "warn",
                              params={"hosts": ", ".join(pending)}))

    vhids = [{v["vhid"] for v in n.carp_vips} for n in reachable]
    if len(reachable) >= 2 and any(vhids):
        if any(v != vhids[0] for v in vhids[1:]):
            checks.append(HaCheck(code="carp_vhid_differs", level="block"))
        else:
            checks.append(HaCheck(code="carp_vhid_match", level="ok", params={"count": str(len(vhids[0]))}))
        skews = {(v["vhid"], v["advskew"]) for n in reachable for v in n.carp_vips}
        by_vhid: dict[str, set[str]] = {}
        for vhid, skew in skews:
            by_vhid.setdefault(vhid, set()).add(skew)
        if any(len(s) < 2 for s in by_vhid.values()) and len(reachable) == 2:
            checks.append(HaCheck(code="carp_same_advskew", level="warn"))
    if len(reachable) >= 2:
        roles = sorted(str(n.role) for n in reachable)
        if any(vhids):
            if roles == ["BACKUP", "MASTER"]:
                checks.append(HaCheck(code="carp_roles_ok", level="ok"))
            elif roles.count("MASTER") > 1:
                checks.append(HaCheck(code="carp_split_brain", level="block"))
            else:
                checks.append(HaCheck(code="carp_roles_unclear", level="warn"))

    pushers = [n for n in reachable if n.config_sync_target]
    for n in pushers:
        clash = sorted(set(n.sync_items) & _SYNC_ITEMS_THAT_COLLIDE)
        checks.append(HaCheck(code="config_sync_active", level="info",
                              params={"host": n.host_name, "target": n.config_sync_target or "",
                                      "items": ", ".join(n.sync_items) or "-"}))
        if clash:
            checks.append(HaCheck(code="config_sync_collides", level="warn",
                                  params={"host": n.host_name, "items": ", ".join(clash)}))
        if not n.config_sync_user or not n.config_sync_password_set:
            checks.append(HaCheck(code="config_sync_no_credentials", level="warn", params={"host": n.host_name}))

    # pfsync and CARP can be complete while no node is set to push its configuration to the partner (``synchronizetoip`` empty on every node): that is
    # not "set up" in the sense of this page (the pair does not keep itself equal), it is "partial" with the reason named.
    no_config_sync = len(reachable) >= 2 and bool(configured) and not pushers
    if no_config_sync:
        checks.append(HaCheck(code="config_sync_missing", level="info"))

    if not reachable:
        state = "unknown"
    elif len(configured) == 0:
        state = "not_configured"
    elif len(configured) == len(reachable) and len(reachable) >= 2 and not no_config_sync and not any(
            c.code in ("sync_interface_no_address", "carp_vhid_differs", "carp_split_brain") for c in checks):
        state = "configured"
    else:
        state = "partial"

    ready = len(reachable) >= 2 and len(reachable) == len(nodes) and not any(
        c.level == "block" for c in checks)
    return state, ready, checks


async def cluster_ha(cluster_name: str, hosts: list[OpnsenseHost]) -> ClusterHa:
    statuses = await get_statuses(hosts)
    nodes = list(await asyncio.gather(*(_read_node(h, statuses.get(h.id, {})) for h in hosts)))
    state, ready, checks = evaluate(nodes)
    return ClusterHa(cluster_name=cluster_name, nodes=nodes, state=state, ready_for_setup=ready, checks=checks)
