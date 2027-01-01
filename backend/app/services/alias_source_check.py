"""Aliases whose content comes from outside: GeoIP, URL, URL table (1.48, N1).

Two questions OPNsense does not answer by itself (both verified live on 26.7):

* **Is there anything to load?** Without a GeoIP database a geoip alias loads EMPTY and ``reconfigure`` says "ok"; so does a URL that
  answers 404. ``geoip_status`` refuses a geoip rollout where the database is missing, ``loaded_check`` reads back what the table holds.
* **Does the loaded table hold an address that matters?** The content of such an alias is not known before the firewall fetched it, so
  the lock-out check can only come after the load: ``loaded_check`` asks ``findReferences`` whether the address OPNexus, the person or a
  management network comes from is in the table of the new alias.

All of it only reads.
"""
import asyncio
import ipaddress

from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.alias import FirewallAlias
from app.models.host import OpnsenseHost
from app.services import opnsense_client
from app.services.opnsense_client import OpnsenseAPIError

# ``missing``: no download address is set up. ``not_downloaded``: one is set but nothing was loaded. ``unknown``: the firewall did not say.
READY, MISSING, NOT_DOWNLOADED, UNKNOWN = "ready", "missing", "not_downloaded", "unknown"
_NO_DATABASE = (MISSING, NOT_DOWNLOADED)


async def geoip_state(host: OpnsenseHost) -> dict:
    try:
        geo = await opnsense_client.get_geoip(host)
    except OpnsenseAPIError:
        geo = None
    if geo is None:
        state = UNKNOWN
    elif geo["address_count"] > 0:
        state = READY
    else:
        state = NOT_DOWNLOADED if geo["configured"] else MISSING
    return {"host_id": str(host.id), "host_name": host.name, "state": state,
            "address_count": geo["address_count"] if geo else None, "timestamp": geo["timestamp"] if geo else None}


async def geoip_status(hosts: list[OpnsenseHost]) -> list[dict]:
    return list(await asyncio.gather(*(geoip_state(host) for host in hosts)))


async def require_geoip(hosts: list[OpnsenseHost]) -> None:
    """A rollout of a geoip alias to a firewall without a database is refused: the alias would be empty there. An answer that cannot
    be read does not refuse (the restricted API user may lack the right); the loaded-table check after the load still shows it."""
    names = [row["host_name"] for row in await geoip_status(hosts) if row["state"] in _NO_DATABASE]
    if names:
        raise api_error(409, ErrorCode.GEOIP_NOT_CONFIGURED, hosts=", ".join(names))


def _count_of(tables, name: str) -> int | None:
    details = tables.get("details") if isinstance(tables, dict) else None
    row = details.get(name) if isinstance(details, dict) else None
    if not isinstance(row, dict):
        return None
    try:
        return int(row.get("count"))
    except (TypeError, ValueError):
        return None


def _address(value: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except ValueError:
        return None


def _single_addresses(networks: list[str]) -> list[str]:
    """The single hosts among the configured management sources (a whole network cannot be asked for in one ``findReferences``)."""
    out = []
    for value in networks:
        try:
            net = ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError:
            continue
        if net.num_addresses == 1:
            out.append(str(net.network_address))
    return out[:8]


async def _check_host(host: OpnsenseHost, name: str, requester: str | None, management: list[str]) -> dict:
    result = {"host_id": str(host.id), "host_name": host.name, "entries": None, "hits": [], "checked": [], "unchecked": []}
    try:
        result["entries"] = _count_of(await opnsense_client.get_table_size(host), name)
    except OpnsenseAPIError:
        result["unchecked"].append("entries")
    try:
        own = await opnsense_client.own_source_address(host)
    except OpnsenseAPIError:
        own = None
    wanted = [("opnexus", _address(own)), ("you", _address(requester))]
    wanted += [("management", value) for value in management]
    for who, address in wanted:
        if address is None:
            result["unchecked"].append(who)
            continue
        try:
            matches = await opnsense_client.find_alias_references(host, address)
        except OpnsenseAPIError:
            matches = None
        if matches is None:
            result["unchecked"].append(who)
            continue
        result["checked"].append(who)
        if name in matches:
            result["hits"].append({"who": who, "address": address})
    return result


async def loaded_check(db: AsyncSession, alias: FirewallAlias, requester: str | None) -> list[dict]:
    """What the table of ``alias`` holds on every firewall it was written to (status pending or success)."""
    from app.routers.governance import get_settings
    management = _single_addresses(list((await get_settings(db)).cleanup_management_sources or []))
    targets = [d.host for d in alias.deployments if d.status in ("pending", "success") and d.host is not None]
    return list(await asyncio.gather(*(_check_host(host, alias.name, requester, management) for host in targets)))
