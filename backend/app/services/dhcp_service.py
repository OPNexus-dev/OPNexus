"""Which DHCP service really hands out addresses on a firewall (1.44, WP-11).

OPNsense 26.7 has three DHCPv4 services: dnsmasq (core), Kea (core) and ISC dhcpd (plugin os-isc-dhcp, settings without an API).
The inventory pages used to show the objects of all three, also those of a switched-off service. Rules (plan 1.44, WP-11):

* dnsmasq is active when `enable` is on and at least one range exists; Kea when `general.enabled` is on;
  ISC is installed when its leases endpoint answers 200 (404 = not installed, 403 or any other failure = unknown, never "missing")
  and active when the service `dhcpd` runs.
* `backend` is the only active service, `mixed` when several are, `none` when none is, `unknown` when a part was unreadable and none is
  active for sure.

Read-only. Only named fields are read (never the Kea DDNS key), leases are asked for one row to learn the status code and are dropped.
The result is cached in the process for 300 s per firewall (B6); a result with an unreadable part only for 60 s, so a repaired
privilege shows up soon.
"""
import asyncio
import time
import uuid as uuid_mod

from app.models.host import OpnsenseHost
from app.schemas.dhcp import DhcpServices, DhcpServiceState
from app.services import opnsense_client
from app.services.opnsense_client import OpnsenseAPIError

CACHE_SECONDS = 300
CACHE_SECONDS_INCOMPLETE = 60

# Service ids in `core/service/search` (live in the 1.44 test on test-fw-3, OPNsense 26.7.10, and the plugin sources there): `dnsmasq`; the ISC v4
# daemon is `dhcpd` and is only listed while it is enabled on an interface (dhcpd.inc, dhcpd_services); Kea registers its DHCPv4 server with the
# name `kea-dhcp` and the id `v4` (kea.inc, kea_services), which the service list turns into the row id `kea-dhcp/v4` (the name `kea-dhcp` is
# shared with v6, the control agent and DDNS, so only the id counts), and only while Kea is enabled. Not listed = not running.
DNSMASQ_SERVICE = "dnsmasq"
ISC_SERVICE = "dhcpd"
KEA_SERVICES = ("kea-dhcp/v4",)

_cache: dict[str, tuple[float, DhcpServices]] = {}


def _now() -> float:
    return time.monotonic()


def _flag(value) -> bool:
    return value in ("1", 1, True)


def _selected(options) -> list[str]:
    """Selected keys of an OPNsense option field ({key: {"value": ..., "selected": 0|1}}); the empty key ("Any"/"None") is not a choice."""
    if not isinstance(options, dict):
        return []
    return sorted(k for k, v in options.items() if k and isinstance(v, dict) and _flag(v.get("selected")))


async def _try(call):
    """(answer, None) or (None, status): status is the HTTP status of a refusal, 0 when there was none (unreachable, broken answer)."""
    try:
        return await call, None
    except OpnsenseAPIError as exc:
        return None, int(getattr(exc, "status", 0) or 0)


def _running(rows: list[dict] | None, *names: str, guessed: bool = False) -> bool | None:
    """Whether one of the services runs. None when the list was unreadable, or when the ids are guesses and none is in the list."""
    if rows is None:
        return None
    for row in rows:
        if row.get("id") in names or row.get("name") in names:
            return _flag(row.get("running"))
    return None if guessed else False


def _dnsmasq(answer, status, services) -> tuple[DhcpServiceState, bool]:
    if answer is None:
        if status == 404:   # no dnsmasq API at all: an old firewall
            return DhcpServiceState(installed=False, enabled=False, running=False), True
        return DhcpServiceState(installed=None, enabled=None, running=None), False
    root = answer.get("dnsmasq") if isinstance(answer, dict) else None
    root = root if isinstance(root, dict) else {}
    ranges = root.get("dhcp_ranges")
    ranges = ranges if isinstance(ranges, dict) else {}
    interfaces = sorted({i for r in ranges.values() if isinstance(r, dict) for i in _selected(r.get("interface"))})
    return DhcpServiceState(installed=True, enabled=_flag(root.get("enable")) and len(ranges) > 0,
                            running=_running(services, DNSMASQ_SERVICE), interfaces=interfaces), True


def _kea(answer, status, services) -> tuple[DhcpServiceState, bool]:
    if answer is None:
        if status == 404:
            return DhcpServiceState(installed=False, enabled=False, running=False), True
        return DhcpServiceState(installed=None, enabled=None, running=None), False
    root = answer.get("dhcpv4") if isinstance(answer, dict) else None
    general = root.get("general") if isinstance(root, dict) else None
    general = general if isinstance(general, dict) else {}
    return DhcpServiceState(installed=True, enabled=_flag(general.get("enabled")) if "enabled" in general else None, running=_running(services, *KEA_SERVICES),
                            interfaces=_selected(general.get("interfaces"))), True


def _isc(answer, status, services) -> tuple[DhcpServiceState, bool]:
    if answer is None:
        if status == 404:   # plugin not installed
            return DhcpServiceState(installed=False, enabled=False, running=False), True
        # 403 (no privilege) and every other failure: unknown, NOT "not installed"
        return DhcpServiceState(installed=None, enabled=None, running=_running(services, ISC_SERVICE)), False
    running = _running(services, ISC_SERVICE)
    return DhcpServiceState(installed=True, enabled=running, running=running), True


def classify(dnsmasq: DhcpServiceState, kea: DhcpServiceState, isc: DhcpServiceState) -> str:
    active = [name for name, state in (("dnsmasq", dnsmasq), ("kea", kea), ("isc", isc)) if state.enabled is True]
    if len(active) > 1:
        return "mixed"
    if active:
        return active[0]
    return "unknown" if any(s.enabled is None for s in (dnsmasq, kea, isc)) else "none"


async def _detect(host: OpnsenseHost) -> DhcpServices:
    (dns_answer, dns_status), (kea_answer, kea_status), (isc_answer, isc_status), (listing, list_status) = await asyncio.gather(
        _try(opnsense_client.dnsmasq_settings(host)), _try(opnsense_client.kea_dhcpv4_settings(host)),
        _try(opnsense_client.isc_leases(host, row_count=1)), _try(opnsense_client.search_services(host)))
    # The lease rows (MAC addresses, names) are not needed: only that the endpoint answered.
    isc_answer = {} if isc_answer is not None else None
    rows = None
    if listing is not None:
        rows = [r for r in (listing.get("rows", []) if isinstance(listing, dict) else []) if isinstance(r, dict)]
    dnsmasq, dns_ok = _dnsmasq(dns_answer, dns_status, rows)
    kea, kea_ok = _kea(kea_answer, kea_status, rows)
    isc, isc_ok = _isc(isc_answer, isc_status, rows)
    unavailable = [name for name, ok in (("dnsmasq", dns_ok), ("kea", kea_ok), ("isc", isc_ok), ("services", rows is not None)) if not ok]
    return DhcpServices(backend=classify(dnsmasq, kea, isc), dnsmasq=dnsmasq, kea=kea, isc=isc, unavailable=unavailable)


async def detect(host: OpnsenseHost, *, fresh: bool = False) -> DhcpServices:
    """The DHCP services of a firewall. `fresh` reads again and replaces the cached answer. Never raises: what cannot be read is None."""
    key = str(host.id)
    cached = _cache.get(key)
    now = _now()
    if cached and not fresh and now < cached[0]:
        return cached[1].model_copy(deep=True)
    result = await _detect(host)
    _cache[key] = (now + (CACHE_SECONDS_INCOMPLETE if result.unavailable else CACHE_SECONDS), result)
    return result.model_copy(deep=True)


def forget(host_id: uuid_mod.UUID | str) -> None:
    _cache.pop(str(host_id), None)
