"""The protection of the Kea Control Agent when it is WRITTEN (1.46 K5; plan 1.44.1 sections 1.3 and 4, backlog K5).

The Control Agent is the REST interface of Kea (`kea-ctrl-agent`): it takes commands such as `config-set`, `lease4-del` or `shutdown` over HTTP. OPNsense generates
its configuration with no authentication at all (``KeaCtrlAgent::generateConfig``, OPNsense 26.7.10: `http-host`, `http-port`, the three control sockets and a
logger, nothing else). So whoever can reach `http-host:http-port` can read and change every lease and every setting of Kea. The model only takes an IPv4 address and a
port (`KeaCtrlAgent.xml`: `general.enabled`, `general.http_host` NetworkField ipv4, `general.http_port` PortField); the default is off, 127.0.0.1, 8000.

The one rule, kept in OPNexus and not left to the firewall (it has none):

    the agent would listen on an address that is not loopback    -> block   kea_ctrl_agent_not_loopback
        = the change leaves the agent ON at such an address, or sets such an address (even while it is off: it would be the address the next switch-on uses).
        A change that only switches an exposed agent OFF, or puts it back to loopback, is never blocked; an edit that leaves an agent that is already open
        and ON as it is (a port change) is blocked, because it keeps the interface open: close it first.
    the new port is the port of a Kea HA peer URL                   -> risk    kea_ha_peer_port_ctrl_agent (the rule of ``kea_ha_guard``; measured live in LIVE-K0:
        HA ran with the agent on loopback and the peers on its port, so this is a risk and no block)
    the agent is ON on the port of the web interface of the firewall -> block   kea_ctrl_agent_port_gui (1.46 live test A, F2: the agent bound 127.0.0.1:443 next to the
        web interface on *:443; every access of the firewall to itself through localhost then landed at the agent: `https://127.0.0.1/` failed with a TLS error, and
        the Kea API answered `http://127.0.0.1:443/`. The web port is the port of the address OPNexus reaches the firewall by (``host.base_url``, 443 or 80 when it names
        none): it is where the GUI listens unless a NAT in between changes it; OPNsense keeps it in `system.webgui.port`, default 443, see ``webgui.inc``)
    the agent is ON on the port of another service of the firewall  -> risk    kea_ctrl_agent_port_service. The TCP ports that a stock OPNsense 26.7.10 listens on (opnsense/core
        26.7.10): 22 SSH (``openssh.inc``, default `Port 22`), 53 DNS of Unbound and dnsmasq (``unbound.inc`` `port`, ``Dnsmasq.xml``), 80 the redirect of the web interface
        (``webgui.inc``, the `:80` socket that redirects to HTTPS), 443 the web interface (default of ``webgui.inc``), 953 the remote control of Unbound
        (``unbound.inc``, `control-port: 953` on 127.0.0.1). UDP-only services (NTP 123, DHCP 67) cannot clash with a TCP listener and are not listed. 8443 is NOT listed:
        no stock OPNsense service listens there (it is a common port for the web interface, which the block above covers when it IS the web port).

The block on a receiver of the Kea sync and everything else that is general to the Kea kinds (the HA sync block, the restart note, the history, taking it back) come from the
kind being in ``network_kinds_dhcp.DHCP_KINDS``. The standard control API of Kea is never called by OPNexus.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import kea_ha_guard, opnsense_client
from app.services.network_kinds_core import risk as _risk
from app.services.opnsense_client import OpnsenseAPIError

KIND = "kea_ctrl_agent"
ENABLED, HOST, PORT = "general.enabled", "general.http_host", "general.http_port"
WHITELIST = {ENABLED, HOST, PORT}
LOOPBACK_HOST = "127.0.0.1"
# TCP ports on which a stock OPNsense 26.7.10 listens (see the module docstring for the places in the source): port -> the service named in the risk.
SERVICE_PORTS: dict[int, str] = {22: "SSH", 53: "DNS (Unbound, dnsmasq)", 80: "web interface (HTTP redirect)", 443: "web interface (HTTPS)", 953: "Unbound remote control"}


def gui_port(host: OpnsenseHost) -> int | None:
    """The port of the web interface as OPNexus reaches it: the port of ``host.base_url``, else 443 (https) or 80 (http); None when the URL cannot be read."""
    try:
        parts = urlsplit(host.base_url or "")
        port = parts.port
    except ValueError:
        return None
    if port:
        return port
    return 80 if parts.scheme == "http" else 443 if parts.scheme == "https" else None


def _address(text: str):
    """The IPv4 address of a text, or None: the model takes a plain address (no mask, no name, no IPv6)."""
    try:
        return ipaddress.IPv4Address(text.strip()) if text.isascii() and text == text.strip() else None
    except ValueError:
        return None


def is_loopback(text: str) -> bool:
    address = _address(text or "")
    return address is not None and address.is_loopback


def validate(merged: dict, touched: set[str] | None) -> None:
    """What the firewall would refuse with a bare 502: the switch is "0" or "1", the host is an IPv4 address, the port is a number from 1 to 65535 (PortField).
    ``touched`` = the fields the change sends (an unrelated edit of an object that was already odd is not stopped for it)."""
    def concerns(name: str) -> bool:
        return touched is None or name in touched

    def wrong(name: str) -> None:
        raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=name)

    if concerns(ENABLED) and merged.get(ENABLED, "") not in ("0", "1"):
        wrong(ENABLED)
    if concerns(HOST) and _address(merged.get(HOST, "")) is None:
        wrong(HOST)
    port = merged.get(PORT, "")
    if concerns(PORT) and not (port.isascii() and port.isdecimal() and 1 <= int(port) <= 65535):
        wrong(PORT)


async def read(host: OpnsenseHost, fields: dict) -> dict:
    """What ``assess`` needs, only when the change names a port or switches the agent on: the ports of the HA peer URLs (``peers`` is ``None`` when the list cannot
    be read, for example by a restricted API user: no verdict) and the port of the web interface (``gui_port``, None when it cannot be told)."""
    if PORT not in fields and fields.get(ENABLED) != "1":
        return {}
    try:
        answer = await opnsense_client.kea_search_peers(host)
    except OpnsenseAPIError:
        return {"peers": None, "gui_port": gui_port(host)}
    rows = answer.get("rows", []) if isinstance(answer, dict) else []
    return {"peers": [{"name": str(r.get("name") or "").strip(), "port": kea_ha_guard.default_port(r.get("url"))} for r in rows if isinstance(r, dict)],
            "gui_port": gui_port(host)}


def assess(before: dict, after: dict, ctx: dict | None, risks: list, warnings: list, blocks: list) -> None:
    """The verdicts in the module docstring. Pure: ``before`` and ``after`` hold the whitelisted dotted paths, ``ctx`` is ``read``."""
    host_after = after.get(HOST, "")
    exposed = not is_loopback(host_after)
    opened = after.get(ENABLED, "") == "1" or host_after != before.get(HOST, "")
    if exposed and opened:
        blocks.append(_risk("kea_ctrl_agent_not_loopback", address=host_after[:45] or "-"))
    ctx = ctx or {}
    port_in_use = after.get(ENABLED, "") == "1" and (after.get(PORT, "") != before.get(PORT, "") or before.get(ENABLED, "") != "1")
    if port_in_use and (after.get(PORT, "").isascii() and after.get(PORT, "").isdecimal()):
        number = int(after[PORT])
        if ctx.get("gui_port") == number:
            blocks.append(_risk("kea_ctrl_agent_port_gui", port=number))
        elif number in SERVICE_PORTS:
            risks.append(_risk("kea_ctrl_agent_port_service", port=number, service=SERVICE_PORTS[number]))
    peers = ctx.get("peers")
    if peers and port_in_use:
        for peer in peers:
            if peer["port"] is not None and str(peer["port"]) == after.get(PORT, ""):
                risks.append(_risk("kea_ha_peer_port_ctrl_agent", port=peer["port"], name=peer["name"][:80]))
