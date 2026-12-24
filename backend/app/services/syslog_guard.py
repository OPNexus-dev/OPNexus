"""Checks for the remote syslog targets (log destinations) OPNexus writes (1.47, B-5; docs/PLAN-1.47-DESIGN-B5.md 3.3).

A target is told apart by ``transport|hostname|port`` (an empty port is 514). The firewall itself accepts the same target twice, which only sends every line
twice, so OPNexus refuses it. Cleartext transports (UDP, TCP) send the logs unencrypted: a warning. A TLS target needs a client certificate when the server asks for
one; that field is never part of what OPNexus sends (it is a certificate reference that differs per firewall), so a new TLS target has none: a warning.

The log target cannot cut the way OPNexus reaches the firewall, so none of this is a risk that needs an acknowledgement.
"""
from __future__ import annotations

from app.models.host import OpnsenseHost
from app.services import opnsense_client
from app.services.network_kinds_core import risk
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError

DEFAULT_PORT = "514"
CLEARTEXT = ("udp4", "udp6", "tcp4", "tcp6")
TLS = ("tls4", "tls6")


def key_of(row: dict) -> tuple[str, str, str]:
    """``(transport, hostname, port)`` of a target as the firewall's list or a form holds it."""
    return (str(row.get("transport") or "").strip().lower(), str(row.get("hostname") or "").strip().lower(), str(row.get("port") or "").strip() or DEFAULT_PORT)


def key_text(row: dict) -> str:
    return "|".join(key_of(row))


async def read(host: OpnsenseHost) -> dict:
    """The firewall's own list of log targets, once: ``{"status": "ok" | "api_missing" | "forbidden", "rows": [row, ...]}``. Any other failure is raised."""
    try:
        rows = await opnsense_client.search_network_objects(host, "syslog_destination")
    except OpnsenseForbiddenError:
        return {"status": "forbidden", "rows": []}
    except OpnsenseAPIError as exc:
        if getattr(exc, "status", None) == 404 or " 404 " in f" {exc} ":
            return {"status": "api_missing", "rows": []}
        raise
    return {"status": "ok", "rows": rows}


def same_target(rows: list[dict], row: dict, own_uuid: str | None) -> list[dict]:
    """The rows of the list other than ``own_uuid`` that hold the same target as ``row``."""
    wanted = key_of(row)
    return [r for r in rows if str(r.get("uuid") or "") != (own_uuid or "") and key_of(r) == wanted and wanted[1]]


def assess(host_name: str, action: str, uuid: str | None, before: dict, after: dict, context: dict, warnings: list, blocks: list) -> None:
    state = context.get("syslog") or {}
    if state.get("status") == "api_missing":
        blocks.append(risk("syslog_api_missing", host=host_name))
        return
    if action == "del":
        return
    transport, hostname, port = key_of(after)
    others = same_target(state.get("rows") or [], after, uuid)
    if others:
        other = others[0]
        blocks.append(risk("syslog_destination_duplicate", host=host_name, transport=transport, hostname=hostname, port=port,
                           other=str(other.get("description") or other.get("uuid") or "")[:80]))
    if transport in TLS and (action == "add" or str(before.get("transport") or "") not in TLS):
        warnings.append(risk("syslog_tls_without_client_cert"))
    if transport in CLEARTEXT:
        warnings.append(risk("syslog_cleartext", transport=transport))
