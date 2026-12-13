"""The two option checks of the DHCP catalogue (1.44 Phase 2, P2-14), as far as they need more than the network inventory.

``dhcp.option_unused``   an own Kea option that no subnet and no reservation lists (it does nothing; a hint).
``dhcp.boot_without_tftp`` a Kea subnet or reservation with a boot file name but neither a TFTP server name nor a next server (clients get a file name
                          and nowhere to fetch it from; a hint). A reservation inherits the TFTP server and next server of its subnet.

Both need reads the inventory of the page does not make (the option list, the option references, the boot fields of subnets and reservations), so
the route reads them here and hands the result to ``dhcp_checks.evaluate`` (which stays pure). What cannot be told - a search that failed, more
objects than ``dhcp_option_refs.CAP`` to read one by one - is ``None`` with a reason, never "nothing found". Configuration only, no lease, no MAC address.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from app.models.host import OpnsenseHost
from app.services import dhcp_option_refs
from app.services.opnsense_client import OpnsenseAPIError

CACHE_SECONDS = 60
# An answer that is not complete (a search refused or failed, more objects than the budget reads) is kept for a shorter time: reading again costs the
# same three searches and up to ``dhcp_option_refs.CAP`` object reads, and must not happen at every view of the card.
CACHE_SECONDS_INCOMPLETE = 20
# {host id: (valid until, the facts)}. Configuration only (no lease, no secret), the same for every account, so one copy per firewall is shared: the card of
# the checks is opened often (and by API tokens), and the reads behind it are three searches and up to ``dhcp_option_refs.CAP`` object reads.
_cache: dict[str, tuple[float, "OptionChecks"]] = {}

BOOT = ("option_data.boot_file_name", "option_data.tftp_server_name", "next_server")


@dataclass(frozen=True)
class OptionChecks:
    unused: list[dict] | None          # None = cannot be told, see unused_reason
    unused_reason: str = ""
    boot: list[dict] | None = None
    boot_reason: str = ""


def _text(value) -> str:
    return value.strip() if isinstance(value, str) else ""


def _now() -> float:
    return time.monotonic()


def forget(host: OpnsenseHost) -> None:
    """After a change of a DHCP object: the next view of the checks reads again."""
    _cache.pop(str(host.id), None)


async def read(host: OpnsenseHost, *, fresh: bool = False) -> OptionChecks:
    """The facts of both checks for one firewall with Kea installed, from the cache for ``CACHE_SECONDS`` (``fresh`` reads again). Never raises: what
    cannot be read is None with a reason. An incomplete answer is kept for ``CACHE_SECONDS_INCOMPLETE`` only."""
    now = _now()
    hit = _cache.get(str(host.id))
    if hit and not fresh and now < hit[0]:
        return hit[1]
    facts = await _read(host)
    for key in [k for k, (until, _) in _cache.items() if now >= until]:
        del _cache[key]
    complete = facts.unused is not None and facts.boot is not None
    _cache[str(host.id)] = (now + (CACHE_SECONDS if complete else CACHE_SECONDS_INCOMPLETE), facts)
    return facts


async def _read(host: OpnsenseHost) -> OptionChecks:
    reads = dhcp_option_refs.Reads(host)         # ONE budget and one read of every search and object for both checks
    unused, unused_reason = None, "section_unavailable"
    try:
        options = await reads.search("kea_option")
        refs, complete = await dhcp_option_refs.collect(host, "kea_option", reads)
    except OpnsenseAPIError:
        options, refs, complete = None, {}, False
    if options is not None:
        found = [{"service": "kea", "kind": "kea_option", "uuid": str(o.get("uuid", "")), "text": _text(o.get("description")) or _text(o.get("code"))}
                 for o in options if str(o.get("uuid", "")) not in refs]
        # An unused option is only "unused" when every user could be read; one that was found to be used is never reported.
        unused, unused_reason = (found, "") if (complete or not found) else (None, "refs_incomplete")
    boot, boot_reason = None, "section_unavailable"
    subnets, ok_subnets = await dhcp_option_refs.rows_with(host, "kea_subnet", BOOT, reads)
    reservations, ok_reservations = await dhcp_option_refs.rows_with(host, "kea_reservation", BOOT, reads)
    if ok_subnets or subnets:
        by_id = {str(s.get("uuid", "")): s for s in subnets}
        items = []
        for s in subnets:
            if _text(s.get("option_data.boot_file_name")) and not _text(s.get("option_data.tftp_server_name")) and not _text(s.get("next_server")):
                items.append({"service": "kea", "kind": "kea_subnet", "uuid": str(s.get("uuid", "")), "text": _text(s.get("subnet"))})
        for r in reservations:
            parent = by_id.get(str(r.get("subnet", "")))
            server = _text(r.get("option_data.tftp_server_name")) or _text(r.get("next_server")) or (
                _text(parent.get("option_data.tftp_server_name")) or _text(parent.get("next_server")) if parent else "")
            if _text(r.get("option_data.boot_file_name")) and not server:
                items.append({"service": "kea", "kind": "kea_reservation", "uuid": str(r.get("uuid", "")), "text": _text(r.get("ip_address"))})
        complete_boot = ok_subnets and ok_reservations
        boot, boot_reason = (items, "") if (complete_boot or items) else (None, "refs_incomplete")
    return OptionChecks(unused=unused, unused_reason=unused_reason, boot=boot, boot_reason=boot_reason)
