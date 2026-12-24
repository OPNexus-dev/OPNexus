"""Would the IPS mode of a profile cut OPNexus off the firewall? (1.47 B-3, S5.) The conservative form of the management-path guard.

With IPS (netmap) Suricata takes the network card over: a mistake in the rules or the interface choice takes the whole path down, also the one OPNexus reaches the
firewall by, and then the automatic way back cannot reach it either. So the question is asked BEFORE the switch, on the live network of the firewall, and every doubt counts
as "unknown", which the caller treats as blocked until a person acknowledges it:

* mode ``ids`` (pcap): Suricata only listens, the path is never touched: ``none``.
* engine ``divert``: the effect on the path is not known (no live measurement yet): ``unknown``, never ``none``.
* engine ``netmap``, per selected interface (identifier or device):
  - it holds the address OPNexus reaches the firewall by or lies on the same network (also a CARP VIP address): ``blocks`` (sure),
  - it is the VLAN PARENT of a VLAN that carries that address: ``blocks`` (netmap on the parent takes the VLANs with it),
  - it carries the default gateway while the address is not on any interface network (the way leads through it, a tunnel carrier too): ``blocks``,
  - another VLAN of the same parent as the management VLAN, a lagg/bridge device, a tunnel or overlay device: ``unknown``,
  - the address is not known or lies on no interface network and no default gateway is known: ``unknown``.
* A user rule that lets the management source pass (``opnexus-mgmt-*``, action pass, bypass) is the exemption OPNexus can write; the guard does not trust it: it only names
  the sources the admin has configured (``cleanup_management_sources``) that no pass rule of the profile covers as ``admin_source_exposed`` (a RISK, not a block).

A way back (rollback, confirm, undo, retry) never calls this: it must stay possible whatever the state (docs/DESIGN-MANAGEMENT-GUARD.md rule 3).
"""
from __future__ import annotations

import ipaddress
from typing import Any

from app.services import management_guard

TUNNEL_PREFIXES = ("tun", "tap", "ovpn", "wg", "gif", "gre", "ipsec", "enc", "vti", "ng")
GROUP_PREFIXES = ("lagg", "bridge")


def _net(text: str):
    try:
        return ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        return None


def _ip(text: str):
    try:
        return ipaddress.ip_interface(str(text).strip()).ip
    except ValueError:
        return None


def _finding(who: str, interface: str, reason: str, *, sure: bool) -> dict:
    return {"who": who, "port": None, "interface": interface, "verdict": "block" if sure else "unknown", "reason": reason, "sure": sure}


def evaluate(host_id: str, host_name: str, *, mode: str, engine: str, selected: list[str], interfaces: list[dict], vips: list[dict], gateways: list[dict],
             management: set, readable: bool = True) -> dict:
    """The answer in the shape of ``management_guard.new_result`` for ONE firewall.

    ``selected``: the interfaces the profile listens on (identifiers or devices, roles already resolved). ``interfaces``: ``{"device", "identifier", "vlan_parent",
    "addresses": [str], "is_management"}``; ``vips``: ``{"interface", "address"}``; ``gateways``: ``{"interface", "is_default"}``; ``management``: the addresses OPNexus reaches
    the firewall by (set of ip objects). ``readable`` False: the network could not be read, which is "unknown" for IPS."""
    result = {"host_id": host_id, "host_name": host_name, "status": "ok", "risk": "none", "opnexus_address_known": bool(management), "findings": []}
    if mode != "ips":
        return result
    findings: list[dict] = result["findings"]
    if not readable:
        result["status"] = "unavailable"
        findings.append(_finding("opnexus", "", "network_unreadable", sure=False))
    elif engine != "netmap":
        findings.append(_finding("opnexus", ",".join(selected), "divert_effect_unknown", sure=False))
    elif not management:
        findings.append(_finding("opnexus", ",".join(selected), "management_address_unknown", sure=False))
    if readable and engine == "netmap" and management:
        _netmap(findings, selected, interfaces, vips, gateways, management)
    sure = any(f["sure"] for f in findings)
    result["risk"] = "blocks" if sure else ("unknown" if findings else "none")
    return result


def _by_name(interfaces: list[dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for row in interfaces:
        for name in (row.get("identifier"), row.get("device")):
            if name:
                out.setdefault(str(name), row)
    return out


def _carries(row: dict, management: set) -> bool:
    """The interface holds the address OPNexus uses or is on the same network as it (the packets of OPNexus enter through it)."""
    if row.get("is_management"):
        return True
    for a in row.get("addresses") or []:
        net = _net(a)
        if net is not None and any(ip in net for ip in management):
            return True
    return False


def _on_link(interfaces: list[dict], management: set) -> bool:
    for row in interfaces:
        for a in row.get("addresses") or []:
            net = _net(a)
            if net is not None and any(ip in net for ip in management):
                return True
    return False


def _netmap(findings: list[dict], selected: list[str], interfaces: list[dict], vips: list[dict], gateways: list[dict], management: set) -> None:
    named = _by_name(interfaces)
    carrier_devices = {row["device"] for row in interfaces if row.get("device") and _carries(row, management)}
    vip_devices = set()
    for vip in vips:
        if _ip(vip.get("address") or "") in management:
            target = named.get(str(vip.get("interface")))
            vip_devices.add(target["device"] if target else str(vip.get("interface")))
    carrier_devices |= vip_devices
    carrier_parents = {row.get("vlan_parent") for row in interfaces if row.get("device") in carrier_devices and row.get("vlan_parent")}
    on_link = _on_link(interfaces, management)
    default_devices = set()
    for gw in gateways:
        if gw.get("is_default") and not gw.get("disabled"):
            target = named.get(str(gw.get("interface")))
            default_devices.add(target["device"] if target else str(gw.get("interface")))
    for name in selected:
        row = named.get(name)
        device = row["device"] if row else name
        label = (row.get("identifier") if row else None) or device
        if row is None:
            findings.append(_finding("opnexus", label, "interface_unknown", sure=False))
        elif device in vip_devices:
            findings.append(_finding("opnexus", label, "carp_vip_interface", sure=True))
        elif device in carrier_devices:
            findings.append(_finding("opnexus", label, "management_interface", sure=True))
        elif device in carrier_parents:
            findings.append(_finding("opnexus", label, "vlan_parent_of_management", sure=True))
        elif not on_link and device in default_devices:
            findings.append(_finding("opnexus", label, "default_gateway_carrier", sure=True))
        elif row.get("vlan_parent") and row["vlan_parent"] in carrier_parents:
            findings.append(_finding("opnexus", label, "sibling_vlan_of_management", sure=False))
        elif device.startswith(GROUP_PREFIXES) or device.startswith(TUNNEL_PREFIXES):
            findings.append(_finding("opnexus", label, "lagg_bridge_or_tunnel_device", sure=False))
        elif not on_link and not default_devices:
            findings.append(_finding("opnexus", label, "path_unclear", sure=False))


def admin_sources_exposed(sources: list[str], profile_user_rules: list[dict]) -> list[str]:
    """The admin sources (CIDR texts) that no ENABLED pass user rule of the profile names (the exemption). Nothing is checked on a profile without IPS by the caller."""
    covered = []
    for rule in profile_user_rules:
        if rule.get("enabled", True) and rule.get("action") == "pass":
            for part in str(rule.get("source") or "").split(","):
                net = _net(part)
                if net is not None:
                    covered.append(net)
    out = []
    for text in sources:
        net = _net(text)
        if net is not None and not any(net.version == c.version and net.subnet_of(c) for c in covered):
            out.append(text)
    return sorted(out)


def carp_interfaces(selected: list[str], interfaces: list[dict], vips: list[dict]) -> list[str]:
    """The selected interfaces that carry a CARP address (IPS there delays or loses CARP advertisements: a failover risk, not a lock-out)."""
    named = _by_name(interfaces)
    carp = set()
    for vip in vips:
        if str(vip.get("mode", "")).lower() == "carp":
            row = named.get(str(vip.get("interface")))
            carp.add(row["device"] if row else str(vip.get("interface")))
    return sorted((named[name].get("identifier") or named[name]["device"]) for name in selected if name in named and named[name]["device"] in carp)


async def check(db, host, desired: dict, selected: list[str]) -> dict:
    """The answer for one firewall, read FRESH from it (the network and the address OPNexus uses)."""
    from app.services import network_service
    from app.services.opnsense_client import OpnsenseAPIError
    if desired.get("mode") != "ips":
        return evaluate(str(host.id), host.name, mode="ids", engine="netmap", selected=selected, interfaces=[], vips=[], gateways=[], management=set())
    try:
        net = await network_service.get_host_network(host)
        management = await network_service.management_addresses(host)
    except OpnsenseAPIError:
        return evaluate(str(host.id), host.name, mode="ips", engine=desired.get("ips_engine") or "netmap", selected=selected, interfaces=[], vips=[], gateways=[], management=set(), readable=False)
    interfaces = [{"device": i.device, "identifier": i.identifier, "vlan_parent": i.vlan_parent, "addresses": [a.address for a in i.addresses], "is_management": i.is_management}
                  for i in net.interfaces]
    vips = [{"interface": v.interface, "address": v.address, "mode": v.mode} for v in net.vips]
    gateways = [{"interface": g.interface, "is_default": g.is_default, "disabled": g.disabled} for g in net.gateways]
    result = evaluate(str(host.id), host.name, mode="ips", engine=desired.get("ips_engine") or "netmap", selected=selected, interfaces=interfaces, vips=vips,
                      gateways=gateways, management={ip for ip in management})
    result["carp_interfaces"] = carp_interfaces(selected, interfaces, vips)
    return result


async def checked(db, host, desired: dict, selected: list[str], *, acknowledge_unknown: bool) -> list[dict]:
    """Refuse (409 MANAGEMENT_PATH_AT_RISK) a sure finding ALWAYS (there is no override of a sure finding for IPS) and an unknown one unless acknowledged."""
    answer = await check(db, host, desired, selected)
    if answer["risk"] == "blocks":
        return management_guard.enforce({"hosts": [answer], "risk": "blocks"}, False)
    return management_guard.enforce({"hosts": [answer], "risk": answer["risk"]}, acknowledge_unknown, strict=True, unavailable_is_risky=True)
