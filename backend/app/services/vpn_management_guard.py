"""Would this VPN change cut the way OPNexus reaches the firewall? (R12, G10)

A VPN has no confirmation window and no automatic revert (a reload of the service can sever the very connection OPNexus
would need for it), so the question is asked before, and a doubtful answer counts like a sure one. OPNexus (and every
configured management source) reaches the firewall THROUGH a tunnel when its address, as the firewall sees it, lies in
the networks on the far side of that tunnel: the remote networks of an IPsec connection, the allowed IPs of the WireGuard
peer, the tunnel network of an OpenVPN server. Changing, removing or newly adding such a tunnel touches that path.

"Sure": a management source lies inside a far-side network. "Unknown": a network cannot be read as an address range, or
OPNexus's own address on this firewall cannot be told and no management source is configured. Nothing is written.
"""
from __future__ import annotations

import ipaddress
import re

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.services import management_guard
from app.services.deploy_flow import guard_before_write


def far_side_networks(kind: str, entity) -> list[str]:
    """The networks that lie on the other side of the tunnel, as written in the central definition."""
    if kind == "ipsec":
        raw = getattr(entity, "remote_networks", "")
    elif kind == "wireguard":
        raw = getattr(entity, "peer_allowed_ips", "")
    elif kind == "openvpn":
        raw = getattr(entity, "server_network", "") if getattr(entity, "role", "") == "server" else ""
    else:
        raise ValueError(kind)
    return [part for part in re.split(r"[\s,]+", str(raw or "")) if part]


def _parse(tokens: list[str]) -> tuple[list, bool]:
    nets, unreadable = [], False
    for token in tokens:
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            unreadable = True        # an alias or a name: only the firewall could tell what it holds
    return nets, unreadable


async def check_vpn(db: AsyncSession, kind: str, entity, hosts: list[OpnsenseHost]) -> dict:
    nets, unreadable = _parse(far_side_networks(kind, entity))
    results = []
    for host in hosts:
        result = management_guard.new_result(host)
        try:
            sources, own_known = await management_guard._sources(db, host)
        except Exception:  # noqa: BLE001 - a hint must never fail the preview
            results.append({**result, "status": "unavailable"})
            continue
        result["opnexus_address_known"] = own_known
        for who, address in sources:
            for net in nets:
                if address.version == net.version and address in net:
                    result["findings"].append({"who": who, "network": str(net), "sure": True, "reason": "tunnel_carries_path"})
        if result["findings"]:
            result["risk"] = "blocks"
        elif unreadable or not own_known:
            # Without a way back, "cannot tell" counts: OPNexus's own address is the path the VPN change could cut.
            result["risk"] = "unknown"
            result["findings"].append({"who": "none" if not sources else "opnexus", "reason": "unreadable_network" if unreadable else "own_address_unknown"})
        results.append(result)
    return management_guard.combine(results)


async def refuse_unless_acknowledged(db: AsyncSession, kind: str, entity, hosts: list[OpnsenseHost], acknowledged: bool) -> None:
    """Without a way back a doubtful answer needs the acknowledgement too (docs/DESIGN-MANAGEMENT-GUARD.md, decision 3)."""
    if not hosts:
        return
    # The question is asked with the acknowledgement given too: what it finds is what the audit entry records (R12b-2).
    await management_guard.checked(lambda: check_vpn(db, kind, entity, hosts), acknowledged, strict=True)


def asked_again_before_writing(db: AsyncSession, kind: str, entity, acknowledged: bool):
    """Around a deploy: the question of ``refuse_unless_acknowledged`` is asked once more for each firewall, after the deploy has
    committed its intent and holds the lock again (the answer may have changed meanwhile). Not after an acknowledgement."""
    return guard_before_write(None if acknowledged else (lambda hosts: refuse_unless_acknowledged(db, kind, entity, hosts, False)))
