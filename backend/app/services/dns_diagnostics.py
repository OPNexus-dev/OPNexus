"""DNS diagnostics (1.44, WP-17): resolve a name on several firewalls, the Unbound statistics card, the blocklist test.

Nothing here changes a firewall. The three calls are the ones the plan names (D5):
  * `resolve`: the lookup of `diagnostics_service.dns_lookup` (a query the firewall sends, answer shown and never stored), for up to 20 firewalls.
    Without a server each firewall asks its own DNS service (127.0.0.1, see LOCAL_RESOLVER), never the random pick of its resolver list.
    The gate of `diagnostics_service._guarded` stays in force: at most 4 probes at a time in this process, one audit entry per firewall.
  * `stats`: `GET /unbound/diagnostics/stats` (`stats_noreset`, resets nothing), cut down to three sums.
  * `blocklist_test`: `POST /unbound/diagnostics/test_blocklist`, which matches a name against the list the firewall already holds.

What keeps `resolve` from being a way to make a firewall query arbitrary servers: the name is checked like every other probe target (shape and
length), a `server` must be an IP address AND a plain forward (port 53) that the cached inventory of that very firewall lists, so a request can only
test an upstream the firewall already uses (the free-text server of the single-firewall lookup in diagnostics_service stays where it is), the number of
firewalls is capped at 20, and the whole fan-out is limited to `RESOLVE_PER_MINUTE` calls a minute in this process (429 with the seconds to wait).
Since 1.44 Phase 2 (P2-01, S-5/Q7-07) every account has its own, smaller allowance on top of that total (`RESOLVE_PER_ACCOUNT`,
`BLOCKLIST_PER_ACCOUNT`): one account that asks too often no longer uses up the total for everybody else.

R21 (access scopes by host group): `resolve` will filter the firewall list by what the caller may see BEFORE the fan-out; there is no such scope in 1.44,
every holder of `hosts.prepare` may probe every firewall, as with the single-firewall lookup.
"""
import asyncio
import ipaddress
import re
import time

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.schemas.dns import DnsBlocklistTest, DnsResolveRecord, DnsResolveResponse, DnsResolveRow, DnsStats
from app.services import diagnostics_service, dns_inventory
from app.services import opnsense_client as client
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError

RESOLVE_PER_MINUTE = 10          # fan-out calls (not firewalls) per minute in this process, all accounts together
RESOLVE_PER_ACCOUNT = 5          # ... and per account: less than the total, so one account cannot use it up alone
# Without a server, `resolve` asks the firewall's own DNS service. OPNsense's lookup script (query_dns.py, 26.7.10) without a server lets drill pick
# from /etc/resolv.conf, which lists 127.0.0.1 AND the upstream servers, and drill picks at random: live on test-fw-3 the same name came back from
# Unbound or "no record" from the upstream from one call to the next, so the fan-out showed false "no record" and false "answers differ" (1.44 live
# test). Asking 127.0.0.1 is what "its own resolver" promises; it reaches nothing outside the firewall.
LOCAL_RESOLVER = "127.0.0.1"
BLOCKLIST_PER_MINUTE = 10        # blocklist tests per firewall and minute, all accounts together
BLOCKLIST_PER_ACCOUNT = 5        # ... per firewall and account
WINDOW_SECONDS = 60
STATS_TTL_SECONDS = 5            # two clicks within this time read Unbound once
STATS_ERROR_TTL_SECONDS = 30     # a statistics read that failed is not repeated for this long (S-5/Q7-07): the answer is the remembered failure

# A domain name as one label after the other: letters, digits, "_" and "-" inside a label (never at its start or end, so nothing that looks like an
# option can reach the script on the firewall), at most 63 per label and 253 in all; no IP literal syntax with colons, no spaces, no Unicode (punycode is fine).
_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
DOMAIN = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")

_calls: dict[str, list[float]] = {}
_stats: dict[str, tuple[float, DnsStats]] = {}
_stats_failed: dict[str, tuple[float, DnsStats]] = {}


def reset() -> None:
    """Forget the rate counters and the stats copies (tests)."""
    _calls.clear()
    _stats.clear()
    _stats_failed.clear()


def _claim_all(*limits: tuple[str, int]) -> int:
    """Count one call under every key of `limits` ((key, calls per minute)) in the last minute, all or none. 0 = allowed (and counted);
    otherwise the seconds to wait for the key that holds the longest (nothing counted)."""
    now = time.monotonic()
    windows = {key: [t for t in _calls.get(key, []) if now - t < WINDOW_SECONDS] for key, _ in limits}
    waits = [max(1, int(WINDOW_SECONDS - (now - windows[key][0]) + 0.999)) for key, limit in limits if len(windows[key]) >= limit]
    if waits:
        _calls.update(windows)
        return max(waits)
    for key, recent in windows.items():
        recent.append(now)
        _calls[key] = recent
    return 0


def _claim(key: str, limit: int) -> int:
    """Count one call under `key` in the last minute. 0 = allowed (and counted); otherwise the seconds to wait (nothing counted)."""
    return _claim_all((key, limit))


def claim_per_minute(key: str, limit: int) -> int:
    """The per-minute counter for other callers (the notification test, RV2-2): 0 = allowed and counted, otherwise the seconds to wait."""
    return _claim_all((key, limit))


def _throttled(wait: int) -> HTTPException:
    return api_error(429, ErrorCode.DNS_DIAGNOSTICS_THROTTLED, wait=wait)


def clean_domain(value: str) -> str:
    value = (value or "").strip().rstrip(".").lower()
    if len(value) > 253 or not DOMAIN.fullmatch(value):
        raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field="domain")
    return value


# ── Resolve on several firewalls ─────────────────────────────────────────────────────────────────────────────────

def _same_address(a: str, b: str) -> bool:
    try:
        return ipaddress.ip_address(a.strip()) == ipaddress.ip_address(b.strip())
    except ValueError:
        return False


async def _is_plain_forward(db: AsyncSession, host: OpnsenseHost, server: str) -> bool:
    """Is `server` an enabled forward of this firewall that a plain lookup (port 53) can test? DNS over TLS and forwards on another port cannot."""
    dns = await dns_inventory.get(db, host)
    return any(f.kind == "forward" and f.enabled and f.port in (None, 53) and _same_address(f.server, server) for f in dns.forwards)


async def _lookup(host: OpnsenseHost, name: str, server: str) -> DnsResolveRow:
    row = DnsResolveRow(host_id=host.id, host_name=host.name)
    try:
        result = await diagnostics_service.dns_lookup(host, name, server)
    except HTTPException as exc:
        row.error = "rejected" if exc.status_code == 422 else "unreachable"
        return row
    row.records = {rtype: DnsResolveRecord(**rec) for rtype, rec in result["records"].items()}
    if result.get("error"):
        row.error, row.message = "query_failed", result["error"]
    else:
        row.ok = True
    return row


async def resolve(db: AsyncSession, hosts: list[OpnsenseHost], name: str, server: str | None, account: str = "") -> DnsResolveResponse:
    """Look `name` up on each firewall (one audit entry per firewall). `hosts` is the list the caller named, without duplicates, at most 20.
    `account` is who asks (the per-account allowance)."""
    name = diagnostics_service.clean_target(name, "name")
    server = diagnostics_service.clean_source(server)
    wait = _claim_all(("resolve", RESOLVE_PER_MINUTE), (f"resolve:{account}", RESOLVE_PER_ACCOUNT))
    if wait:
        raise _throttled(wait)
    rows: dict[str, DnsResolveRow] = {}
    todo: list[OpnsenseHost] = []
    for host in hosts:     # the inventory is read one firewall after the other: the database session is not shared between tasks
        refusal = "disabled" if not host.enabled else "server_not_forward" if server and not await _is_plain_forward(db, host, server) else None
        if refusal:
            rows[str(host.id)] = DnsResolveRow(host_id=host.id, host_name=host.name, error=refusal)
        else:
            todo.append(host)
    for row in await asyncio.gather(*(_lookup(host, name, server or LOCAL_RESOLVER) for host in todo)):
        rows[str(row.host_id)] = row
    return DnsResolveResponse(name=name, server=server, results=[rows[str(host.id)] for host in hosts])


# ── Statistics ───────────────────────────────────────────────────────────────────────────────────────────────────

def _count(value) -> int:
    number = int(str(value))
    if number < 0:
        raise ValueError("negative counter")
    return number


def parse_stats(host: OpnsenseHost, data) -> DnsStats:
    """The three sums of `total.num` (queries, cachehits, cachemiss). Everything else of the answer (per thread, times, histograms) is dropped."""
    out = DnsStats(host_id=host.id)
    if not isinstance(data, dict) or data.get("status") != "ok":
        out.reason = "not_running"           # {"status": "failed"}: the wrapper found no running Unbound
        return out
    try:
        num = data["data"]["total"]["num"]
        out.queries, out.cache_hits, out.cache_misses = _count(num["queries"]), _count(num["cachehits"]), _count(num["cachemiss"])
    except (KeyError, TypeError, ValueError):
        out.queries = out.cache_hits = out.cache_misses = None
        out.reason = "invalid_answer"
        return out
    out.available = True
    out.hit_ratio = round(min(1.0, out.cache_hits / out.queries), 4) if out.queries else None
    return out


async def stats(host: OpnsenseHost) -> DnsStats:
    key = str(host.id)
    cached = _stats.get(key)
    if cached and time.monotonic() - cached[0] < STATS_TTL_SECONDS:
        return cached[1]
    failed = _stats_failed.get(key)
    if failed and time.monotonic() - failed[0] < STATS_ERROR_TTL_SECONDS:
        return failed[1]
    try:
        out = parse_stats(host, await client.unbound_stats(host))
    except OpnsenseForbiddenError:
        out = DnsStats(host_id=host.id, reason="forbidden")
    except OpnsenseAPIError:
        out = DnsStats(host_id=host.id, reason="unreachable")
    if out.available:
        _stats[key] = (time.monotonic(), out)
        _stats_failed.pop(key, None)
    else:
        _stats_failed[key] = (time.monotonic(), out)
    return out


# ── Blocklist test ───────────────────────────────────────────────────────────────────────────────────────────────

def parse_blocklist_answer(domain: str, data) -> DnsBlocklistTest:
    """{"status": "OK", "action": "Block"|"Pass", "policy": {...}} (source dnsbl_match.py and DiagnosticsController::testBlocklistAction).
    Anything else raises OpnsenseAPIError. Nothing of `policy` is passed on (source networks, ids, list names): live on 26.7.10 the answer names no
    policy, so the route does not claim one (LBC-9)."""
    if not isinstance(data, dict) or str(data.get("status", "")).lower() != "ok" or data.get("action") not in ("Block", "Pass"):
        raise OpnsenseAPIError("Blocklistentest: keine auswertbare Antwort der Firewall")
    return DnsBlocklistTest(domain=domain, blocked=data["action"] == "Block")


async def blocklist_test(db: AsyncSession, host: OpnsenseHost, domain: str, account: str = "") -> DnsBlocklistTest:
    domain = clean_domain(domain)
    inventory = await dns_inventory.get(db, host)
    # S-11: an inventory that never delivered the blocklists (never read, the API user may not read `settings/get`: search fallback) does not say
    # there is none; "no active policy" would be a statement about something that is unknown.
    if inventory.fetched_at is None or inventory.source == "search_fallback" or "blocklists" in inventory.unavailable:
        raise api_error(409, ErrorCode.DNS_BLOCKLIST_STATE_UNKNOWN)
    if not any(b.enabled for b in inventory.blocklists):
        raise api_error(409, ErrorCode.DNS_NO_ACTIVE_BLOCKLIST)
    wait = _claim_all((f"blocklist:{host.id}", BLOCKLIST_PER_MINUTE), (f"blocklist:{host.id}:{account}", BLOCKLIST_PER_ACCOUNT))
    if wait:
        raise _throttled(wait)

    async def call() -> DnsBlocklistTest:
        return parse_blocklist_answer(domain, await client.unbound_test_blocklist(host, domain))
    return await diagnostics_service._guarded(host, "dns_blocklist", domain, {"domain": domain}, call)
