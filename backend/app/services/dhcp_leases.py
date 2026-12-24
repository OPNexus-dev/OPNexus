"""The DHCP lease table of a firewall (1.44, WP-14): dnsmasq, Kea and ISC, read live and handed through.

Leases are personal data (MAC addresses, device names). The rules of this module, every one of them tested (test_dhcp_leases.py):

* **Never stored.** No database row of a lease, no cache, no metric. The answer of the firewall is turned into the response and
  forgotten. (Only the DHCP *service detection* is cached, and it holds no lease.) The one thing that is recorded is THAT somebody looked
  (`audit_personal_view`, P2-04, Q7-10): who, which firewall, how many rows, which services - never a row, a name, a filter text or a MAC address.
* **Never logged.** No log line and no error text carries a row, a MAC address or a host name. A failure is reported as the name of the
  service that failed, nothing else; the text of an error of the firewall is dropped, and a row that cannot be read is counted, not shown.
* **Whitelist.** Of every row only the fields of `NetLease` are taken, each one validated and cut to a length (`normalise`). What
  the firewall adds beyond that (client ids, DUIDs, sort keys, ...) is dropped.
* **Bounded.** At most `MAX_ROWS` rows are asked for and returned (`stats.truncated` tells), and one firewall is read at most once per
  `THROTTLE_SECONDS` (`claim`): a lease table cannot be cached, so the protection of the firewall is a refusal, not an old answer.

Row keys (fixtures dnsmasq_leases_search / kea_leases4_search / isc_leases_search): dnsmasq and Kea from the OPNsense 26.7.10 source
(Dnsmasq/Api/LeasesController.php, Kea/Api/LeasesController.php), ISC from the plugin source; "from source code, not live" (the lab has no
leases). UNCHECKED: whether the three searches honour `rowCount` (the caps below are applied again here), the meaning of `expire = 0` in
dnsmasq (taken as "no expiry") and the time zone of the ISC `ends` (taken as UTC, as dhcpd writes its lease file).
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import time
import uuid as uuid_mod
from datetime import datetime, timezone

from app.models.host import OpnsenseHost
from app.schemas.dhcp import DhcpServices, LeaseList, NetLease
from app.services import audit_service, opnsense_client
from app.services.opnsense_client import OpnsenseAPIError
from app.services.text_clean import text_clean

logger = logging.getLogger(__name__)

MAX_ROWS = 2000
GUARD_MAX_ROWS = 500           # the lock-out guard of a change preview only looks for one lease (OPNexus's own): fewer rows, and no more often than
                               # every THROTTLE_SECONDS per firewall (key "guard_leases"); a longer table than this counts as "cannot tell"
THROTTLE_SECONDS = 10          # one lease read per firewall in this time; a second one is refused with the seconds to wait
CONFIG_THROTTLE_SECONDS = 15   # the same for the config.xml read of the ISC section (a full backup download)
FRESH_THROTTLE_SECONDS = 30    # `/dhcp?fresh=1` reads the service detection again at most this often per firewall; sooner it answers from the cache (Q7-07)
GLOBAL_SHARE = 3               # a firewall-wide ceiling for a per-account read: one read per `interval / GLOBAL_SHARE`, whoever asks (see `claim`)

BACKENDS = ("dnsmasq", "kea", "isc")
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}\Z")

_last_read: dict[tuple[str, str], float] = {}


def _now() -> float:
    return time.monotonic()


def account_key(request) -> str:
    """Who asks, for the per-account allowances: the id of the signed-in account (a session and every token of it count as one)."""
    user = getattr(getattr(request, "state", None), "user", None)
    return str(getattr(user, "id", "") or "anonymous")


def claim(host_id: uuid_mod.UUID | str, what: str, interval: int, *, force: bool = False, account: str | None = None) -> int:
    """Take the right to read `what` from this firewall now. 0 = taken (the caller reads); otherwise the seconds to wait (nothing taken).
    The time of the last read is the only thing kept, per firewall and kind of read: no content. `force` takes it anyway (a read that
    must happen, e.g. the one that decides a write) and starts the interval from now.

    Without `account` the interval holds for everybody together (one read per firewall in `interval` seconds). With `account` (S-5/Q7-07)
    it holds per account, and the firewall-wide ceiling is looser: one read per `interval / GLOBAL_SHARE` seconds whoever asks. So an account that
    reads at its limit no longer shuts every other account out for the whole interval, and the firewall is still not read more often than that."""
    now = _now()
    keys = [((str(host_id), what), interval)]
    if account is not None:
        keys = [((str(host_id), f"{what}:{account}"), interval), ((str(host_id), what), -(-interval // GLOBAL_SHARE))]
    if not force:
        waits = [max(1, int(span - (now - last) + 0.999)) for key, span in keys if (last := _last_read.get(key)) is not None and now - last < span]
        if waits:
            return max(waits)
    for key, _ in keys:
        _last_read[key] = now
    return 0


def release(host_id: uuid_mod.UUID | str, what: str) -> None:
    """Give the right of `claim` back: the next read of `what` from this firewall is not refused for the interval (H-2: the throttle of the lock-out
    guard is OPNexus's own protection against a flood, not a reason to refuse the counter-change that follows a change OPNexus just made)."""
    _last_read.pop((str(host_id), what), None)


def forget(host_id: uuid_mod.UUID | str) -> None:
    for key in [k for k in _last_read if k[0] == str(host_id)]:
        _last_read.pop(key, None)


# ── one row -> NetLease (pure) ─────────────────────────────────────────────────────────────────────────────────

class _Skip(Exception):
    """A row that cannot be used. Carries nothing: the row must not end up in a message."""


def _text(value, limit: int = 128) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return ""
    return text_clean(str(value), limit)       # also drops bidi and zero-width characters (Q7-13): a name that looks like another one


def _mac(value) -> str:
    text = _text(value, 32).lower()
    return text if _MAC.match(text) else ""


def _address(value) -> str:
    try:
        return str(ipaddress.ip_address(_text(value, 64)))
    except ValueError:
        raise _Skip from None


def _epoch(value) -> datetime | None:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    try:
        seconds = int(value)
        return datetime.fromtimestamp(seconds, tz=timezone.utc) if seconds > 0 else None   # 0 = no expiry (dnsmasq; unchecked)
    except (ValueError, OverflowError, OSError):
        return None


def _isc_time(value) -> datetime | None:
    try:
        return datetime.strptime(_text(value, 32), "%Y/%m/%d %H:%M:%S").replace(tzinfo=timezone.utc)   # dhcpd writes UTC (unchecked)
    except ValueError:
        return None


def _one(backend: str, row: dict) -> NetLease:
    isc = backend == "isc"
    hostname = _text(row.get("hostname"), 253)
    status = _text(row.get("status"), 16).lower()
    return NetLease(
        backend=backend,
        interface=_text(row.get("if_descr")) or _text(row.get("if_name")) or _text(row.get("if")),
        address=_address(row.get("address")),
        mac=_mac(row.get("mac" if isc else "hwaddr")),
        vendor=_text(row.get("man" if isc else "mac_info")),
        hostname="" if hostname == "*" else hostname,        # dnsmasq writes "*" for a client without a name
        expires_at=_isc_time(row.get("ends")) if isc else _epoch(row.get("expire")),
        kind="static" if _text(row.get("type" if isc else "lease_type"), 16).lower() == "static" else "dynamic",
        online=(status == "online") if isc and status in ("online", "offline") else None,
        reservation_ref=None,
        # ISC lists its static assignments next to the leases (live, L-A1): a row of the configuration has no `binding`; only `binding: active` is a lease
        held=_text(row.get("binding"), 16).lower() == "active" if isc else True,
    )


def _sort_key(lease: NetLease) -> tuple:
    address = ipaddress.ip_address(lease.address)
    return (lease.interface.lower(), address.version, int(address), lease.backend)


def normalise_counted(backend: str, rows) -> tuple[list[NetLease], int, int]:
    """(leases, inactive, skipped). `inactive`: Kea leases whose `state` is not 0 (declined, expired-reclaimed: not an active lease, so
    not listed) and ISC static assignments without an address (they come as a row with `address: ""` and are no lease and no damaged row). `skipped`: rows that could not be read (not a dict, no valid address, ...). Sorted by interface and address."""
    leases: list[NetLease] = []
    inactive = skipped = 0
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            skipped += 1
            continue
        if backend == "kea" and _text(row.get("state"), 8) != "0":        # only state 0 is an active lease; a row without state is not one
            inactive += 1
            continue
        if backend == "isc" and not _text(row.get("address"), 64) and _text(row.get("type"), 16).lower() == "static":
            inactive += 1
            continue
        try:
            leases.append(_one(backend, row))
        except (_Skip, ValueError, TypeError):      # a pydantic ValidationError is a ValueError; its text would quote the row, so it is dropped
            skipped += 1
    leases.sort(key=_sort_key)
    return leases, inactive, skipped


def normalise(backend: str, rows) -> list[NetLease]:
    """The active leases of one service's answer (`rows` of the search response) as `NetLease`, whitelisted and sorted."""
    return normalise_counted(backend, rows)[0]


# ── the three reads ────────────────────────────────────────────────────────────────────────────────────────────

_CALLS = {"dnsmasq": "dnsmasq_leases", "kea": "kea_leases4", "isc": "isc_leases"}      # looked up by name at call time


async def _read(name: str, host: OpnsenseHost, limit: int = MAX_ROWS) -> list | None:
    """The rows of one service, or None when it did not answer. Nothing of the answer or of an error is logged."""
    try:
        answer = await getattr(opnsense_client, _CALLS[name])(host, row_count=limit + 1)
    except OpnsenseAPIError as exc:
        logger.info("DHCP leases of %s: %s answered with an error (status %s)", host.name, name, getattr(exc, "status", None) or "-")
        return None
    rows = answer.get("rows") if isinstance(answer, dict) else None
    return rows if isinstance(rows, list) else None


def read_services(services: DhcpServices, listed: LeaseList) -> list[str]:
    """The services whose leases were part of `listed` (installed, not switched off, and they answered)."""
    return [name for name in BACKENDS
            if getattr(services, name).installed and getattr(services, name).enabled is not False and name not in listed.unavailable]


async def audit_personal_view(action: str, host: OpnsenseHost, *, rows: int, services: list[str] | None = None, listing: str | None = None) -> None:
    """Record that personal data (the lease table, an export, a search over leases) was shown: kind `dhcp`, the `action` (e.g. `leases.view`), the
    firewall, the number of rows, the services and, for an export, which list it was (`listing`, e.g. `dns_host`: a fixed name, not content). The actor is the account of the request (audit context). NEVER the rows, a name, a MAC address
    or the text of a filter or search: the entry answers "who looked at the devices of which firewall, when", not "what did they see" (Q7-10)."""
    details: dict = {"rows": int(rows)}
    if services is not None:
        details["services"] = [name for name in BACKENDS if name in services]
    if listing:
        details["list"] = listing
    await audit_service.persist(kind="dhcp", action=action, host_id=str(host.id), host_name=host.name, status="ok", details=details)


async def leases(host: OpnsenseHost, services: DhcpServices, limit: int = MAX_ROWS) -> LeaseList:
    """The leases of the services `detect` found installed and not switched off. A service whose state is unknown is not asked (it is
    listed as unavailable); one that fails is listed as unavailable and the others still answer."""
    asked: list[str] = []
    unavailable: list[str] = []
    for name in BACKENDS:
        state = getattr(services, name)
        if state.installed is None:
            unavailable.append(name)
        elif state.installed and state.enabled is not False:
            asked.append(name)
    answers = await asyncio.gather(*(_read(name, host, limit) for name in asked))
    rows: list[NetLease] = []
    total = inactive = skipped = 0
    truncated = False
    for name, answer in zip(asked, answers):
        if answer is None:
            unavailable.append(name)
            continue
        total += len(answer)
        truncated = truncated or len(answer) > limit
        got, off, bad = normalise_counted(name, answer[:limit])
        rows += got
        inactive += off
        skipped += bad
    rows.sort(key=_sort_key)
    truncated = truncated or len(rows) > limit
    rows = rows[:limit]
    return LeaseList(rows=rows, unavailable=sorted(set(unavailable)),
                     stats={"total": total, "shown": len(rows), "truncated": int(truncated), "skipped": skipped, "inactive": inactive})
