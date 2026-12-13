"""DNS diagnosis E8 (1.44 Phase 2, P2-12): does a DNS change work, and do the upstreams answer. Nothing here changes a firewall.

  * `live_check`: after a host override (`dns_host`, A or AAAA) was applied, ask the firewall's own Unbound (127.0.0.1) for the name and compare the
    answer with the address that was just configured. It is additional information only: it never changes `verified` (a cache can mislead in
    both directions, DESIGN-DNS E8) and every failure is `match = None` ("not checked"), never an error of the change.
  * `upstreams`: `GET /unbound/diagnostics/dumpinfra` (the infra cache of Unbound: RTT, lame, TTL per server address), cut down to the addresses of
    the forwards and DoT servers this firewall is configured with. Everything else in the cache (the authoritative servers Unbound talked to on its
    own) is dropped. A configured upstream that is not in the cache has not answered yet ("unknown").
  * `localdata`: `GET /unbound/diagnostics/listlocaldata` filtered by a text, at most `LOCALDATA_MAX_ROWS` rows. The rows can carry the names of DHCP
    clients (`regdhcp`), so the route needs `hosts.leases`, the view is audited (no content) and nothing is stored.

UNCHECKED: the answer shapes of dumpinfra and listlocaldata were captured live on the test firewalls, but the lab holds no DoT upstream; a DoT server
that answers over TLS only may or may not appear in the infra cache under its address (the hint says "not seen", not "down").
"""
import asyncio
import ipaddress
import re
import time

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.schemas.dns import DnsLiveCheck, DnsLocalData, DnsLocalRow, DnsUpstream, DnsUpstreams
from app.services import audit_service, diagnostics_service, dns_diagnostics, dns_inventory, opnsense_client
from app.services.network_kinds_core import flatten
from app.services.opnsense_client import OpnsenseAPIError
from app.services.text_clean import text_clean

LOCAL_RESOLVER = "127.0.0.1"
LIVE_CHECK_TYPES = ("A", "AAAA")
LIVE_CHECK_SECONDS = 4            # the check runs while the change lock is held: it never waits longer than this, and never for a free probe slot
LOCALDATA_THROTTLE_SECONDS = 10   # per firewall and account (the route claims it before it reads)
MAX_ANSWERS = 10
LOCALDATA_MAX_ROWS = 200
MAX_UPSTREAMS = 50                # configured upstreams shown at most
MAX_INFRA_ROWS = 5000             # rows of the infra cache looked at at most (a busy resolver holds many authoritative servers)
UPSTREAMS_CACHE_SECONDS = 30      # per firewall: the infra cache is read at most this often (the DNS page asks on every view)


def _entries_of(text) -> list[str]:
    """The entries of a comma separated list field (blanks and commas separate)."""
    return [part for part in re.split(r"[,\s]+", str(text or "")) if part]


def _zone_of(entry: str) -> str:
    return entry.strip().lower().rstrip(".").removeprefix("*.")


def _address(value) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _address_of(answer) -> str | None:
    """The address in one answer line of the lookup (`name. 300 IN A 192.0.2.10`: the last field), or None."""
    fields = str(answer).split()
    return _address(fields[-1]) if fields else None


# ── live check after a change ────────────────────────────────────────────────────────────────────────────────────

def _host_override_target(expected: dict) -> tuple[str, str, str] | None:
    if str(expected.get("enabled", "1")) != "1":
        return None
    rr = str(expected.get("rr") or "A").upper()
    hostname, domain = str(expected.get("hostname") or "").strip(), str(expected.get("domain") or "").strip()
    address = _address(expected.get("server"))
    if rr not in LIVE_CHECK_TYPES or not hostname or "*" in hostname or address is None:
        return None
    if (rr == "A") != (ipaddress.ip_address(address).version == 4):
        return None
    return dns_inventory.fqdn(hostname, domain), rr, address


def _host_alias_target(expected: dict, parent: dict | None = None) -> tuple[str, str, str] | None:
    """An alias answers with the address of the host override it belongs to (P2-16): its own name and domain, the type and address of the parent. No
    parent (not readable), a parent that is switched off or no address record, a switched-off alias or a wildcard: nothing to look up."""
    if parent is None or str(expected.get("enabled", "1")) != "1":
        return None
    hostname, domain = str(expected.get("hostname") or "").strip(), str(expected.get("domain") or "").strip()
    target = _host_override_target(parent)
    if target is None or not hostname or "*" in hostname:
        return None
    return dns_inventory.fqdn(hostname, domain), target[1], target[2]


BLOCKLIST_TYPE = "BLOCKLIST"      # the "record type" of the check of a blocklist policy: it asks the blocklist test, not the resolver


def _dnsbl_target(expected: dict) -> tuple[str, str, str] | None:
    """The blocklist test after a policy was applied (P2-18): a name the policy blocks by its own entries (`blocklists` first, then `wildcards`),
    expected "Block". Nothing to ask when the policy is switched off, when it is limited to client networks (the test asks as 127.0.0.1, which such a
    policy does not cover), or when it has no entry of its own (a downloaded list is not known to OPNexus: no name to ask for). A name the allowlist
    names is no proof either way and is skipped."""
    if str(expected.get("enabled", "1")) != "1" or _entries_of(expected.get("source_nets")):
        return None
    allowed = {_zone_of(e) for e in _entries_of(expected.get("allowlists"))}
    for entry in (*_entries_of(expected.get("blocklists")), *_entries_of(expected.get("wildcards"))):
        name = _zone_of(entry)
        if name and "*" not in name and name not in allowed:
            return name, BLOCKLIST_TYPE, "Block"
    return None


# The kinds that get a live check, each with the function that says what to look up: (name, record type, address) or None. A kind registers
# itself here and nowhere else. A kind that is judged by the object it belongs to also names it in PARENT_KINDS: (kind of the parent, field of the
# change that holds the parent's id); the function then gets the parent's fields as its second argument.
LIVE_CHECK_KINDS = {"dns_host": _host_override_target, "dns_host_alias": _host_alias_target, "dns_dnsbl": _dnsbl_target}
PARENT_KINDS = {"dns_host_alias": ("dns_host", "host")}


def live_check_target(kind: str, action: str, expected: dict, parent: dict | None = None) -> tuple[str, str, str] | None:
    """(name, record type, address) that a change of this kind should make Unbound answer, or None when there is nothing to look up: a kind
    without a live check, a delete, a switched-off entry, a record that is no A/AAAA, a wildcard, or no usable name or address."""
    target = LIVE_CHECK_KINDS.get(kind)
    if target is None or action not in ("add", "set"):
        return None
    return target(expected, parent) if kind in PARENT_KINDS else target(expected)


async def _parent_of(host: OpnsenseHost, kind: str, expected: dict, seconds: float) -> dict | None:
    """The fields of the object a change belongs to, as the firewall holds it now; None when there is none to read or it cannot be read in time."""
    parent_kind, key = PARENT_KINDS[kind]
    uuid = str(expected.get(key) or "").strip()
    if not uuid:
        return None
    try:
        node = await asyncio.wait_for(opnsense_client.get_network_item(host, parent_kind, uuid), seconds)
    except Exception:       # noqa: BLE001 - extra information about a change that is done: whatever goes wrong is "not checked"
        return None
    return flatten(parent_kind, node) if node else None


async def live_check(host: OpnsenseHost, kind: str, action: str, expected: dict) -> DnsLiveCheck | None:
    """None = this change has no live check. Otherwise `match` is True (the firewall answers with the new address), False (it answers
    something else, or nothing) or None (not checked: the lookup failed). Never raises."""
    started = time.monotonic()
    parent = await _parent_of(host, kind, expected, LIVE_CHECK_SECONDS) if kind in PARENT_KINDS and action in ("add", "set") else None
    target = live_check_target(kind, action, expected, parent)
    if target is None:
        return None
    name, rr, address = target
    check = DnsLiveCheck(name=name, record_type=rr, expected=address, check="blocklist" if rr == BLOCKLIST_TYPE else "lookup")
    if rr == BLOCKLIST_TYPE:
        return await _blocklist_check(host, check, LIVE_CHECK_SECONDS - (time.monotonic() - started))
    if not diagnostics_service.slot_free():        # the probes of the page are busy: do not queue behind them while the change lock is held
        return check
    left = LIVE_CHECK_SECONDS - (time.monotonic() - started)
    if left <= 0:           # the read of the parent used the whole budget: the check never runs longer than LIVE_CHECK_SECONDS in total
        return check
    try:
        result = await asyncio.wait_for(diagnostics_service.dns_lookup(host, name, LOCAL_RESOLVER), left)
    except Exception:       # noqa: BLE001 - the check is extra information about a change that is done: whatever goes wrong is "not checked"
        return check
    if result.get("error"):
        return check
    record = (result.get("records") or {}).get(rr)
    answers = [a for a in (_address_of(x) for x in (record or {}).get("answers", [])) if a][:MAX_ANSWERS]
    check.answered = answers
    check.match = address in answers
    return check


async def _blocklist_check(host: OpnsenseHost, check: DnsLiveCheck, left: float) -> DnsLiveCheck:
    """Ask the blocklist test (a read of the file the firewall holds: nothing is resolved, nothing written) whether the name is blocked. Right after the
    apply the lists may still be loading: "Pass" then says "not blocked (yet)" (`match` False), never that the change failed. Anything that goes wrong
    (older firewall, no answer, no time left) is "not checked"."""
    if left <= 0:
        return check
    try:
        answer = dns_diagnostics.parse_blocklist_answer(check.name, await asyncio.wait_for(opnsense_client.unbound_test_blocklist(host, check.name), left))
    except Exception:       # noqa: BLE001 - extra information about a change that is done: whatever goes wrong is "not checked"
        return check
    check.answered = ["Block" if answer.blocked else "Pass"]
    check.match = answer.blocked
    return check


# ── upstream state ───────────────────────────────────────────────────────────────────────────────────────────────

def _int(value) -> int | None:
    try:
        return int(str(value).strip())
    except ValueError:
        return None


DEFAULT_DNS_PORT = 53


def _infra_key(value) -> tuple[str, int] | None:
    """(address, port) of the `ip` field of one infra row. Unbound writes `address@port` for every port other than 53 (a forward with its own port
    `127.0.0.1@53053`, every DoT server `9.9.9.9@853`, IPv6 `2001:db8::53@853`) and the bare address for port 53. None = no address."""
    address, _, port = str(value).strip().rpartition("@") if "@" in str(value) else (str(value), "", "")
    key = _address(address)
    if key is None:
        return None
    if not port:
        return key, DEFAULT_DNS_PORT
    return (key, int(port)) if port.isascii() and port.isdecimal() and 0 < int(port) < 65536 else None       # "²" or an Arabic digit is no port (int() would raise)


def _lame(row: dict) -> bool:
    """A server is lame when Unbound flagged it: not DNSSEC capable (`dnssec`), not recursive (`rec`), or lame for A queries (`A`) or others
    (`other`). The `lame` field of OPNsense is NOT used: its wrapper sets it to true as soon as the word `lame` is in the line, and Unbound prints
    that word for every server (`... lame dnssec 0 rec 0 A 0 other 0`), so it is true for all of them (live, 1.44 L-A6: 42 of 42 rows).
    A row without these four counters is not called lame."""
    return any((_int(row.get(flag)) or 0) != 0 for flag in ("dnssec", "rec", "A", "other"))


UNBOUND_BACKOFF_RTO_MS = 12000       # Unbound's USEFUL_SERVER_TOP_TIMEOUT / 10: a retransmit timeout this long means the server keeps timing out (it is only probed now and then)


def _timeouts(row: dict) -> int:
    """The queries Unbound counts as timed out for this server (`tA`, `tAAAA`, `tother`), but only while it backs off: `rto` is at least
    UNBOUND_BACKOFF_RTO_MS (a server that timed out once, long ago, has a normal `rto` again). Live 1.44 LE-1: a server that never answered
    showed `rtt 376 rto 24064 tA 3` and no lame flag, so it was shown as "ok"."""
    count = sum(_int(row.get(key)) or 0 for key in ("tA", "tAAAA", "tother"))
    return count if count > 0 and (_int(row.get("rto")) or 0) >= UNBOUND_BACKOFF_RTO_MS else 0


def parse_dumpinfra(answer, configured: list[tuple]) -> list[DnsUpstream]:
    """One row per configured upstream `(address, kind, domain[, port])` (kind "forward" or "dot"). The row says what the infra cache knows about that
    server: `state` "ok", "lame" or "timeout" (it does not answer, LE-1), the round-trip time and the TTL; a server that is not in the cache is "unknown". The port, when it is given,
    must match the one in the cache entry (`address@port`, no port = 53); without a port every entry of the address counts. Cache entries of any
    other address are not looked at again."""
    by_address: dict[str, list[tuple[int, dict]]] = {}
    rows = answer.get("data") if isinstance(answer, dict) else None
    for row in (rows[:MAX_INFRA_ROWS] if isinstance(rows, list) else []):
        key = _infra_key(row.get("ip")) if isinstance(row, dict) else None
        if key is not None:
            by_address.setdefault(key[0], []).append((key[1], row))
    out = []
    for server, kind, domain, *rest in configured:
        port = rest[0] if rest else None
        known = [r for p, r in by_address.get(_address(server) or "", []) if port is None or p == port]
        if not known:
            out.append(DnsUpstream(address=text_clean(server, 64), kind=kind, domain=text_clean(domain, 255)))
            continue
        rtts = [v for v in (_int(r.get("rtt")) for r in known) if v is not None]
        ttls = [v for v in (_int(r.get("ttl")) for r in known) if v is not None]
        timed_out = [_timeouts(r) for r in known]
        silent = all(timed_out)             # every zone entry of the address backs off: it answers nobody (one answering zone entry is enough for "answers")
        out.append(DnsUpstream(address=text_clean(server, 64), kind=kind, domain=text_clean(domain, 255), known=True,
                               state="timeout" if silent else "lame" if any(_lame(r) for r in known) else "ok",
                               timeouts=sum(timed_out) if silent else 0,
                               rtt_ms=min(rtts) if rtts else None, ttl_s=max(ttls) if ttls else None))
    return out


_upstreams_cache: dict[str, tuple[float, DnsUpstreams]] = {}


def reset() -> None:
    """Forget the cached upstream readings (tests)."""
    _upstreams_cache.clear()


async def upstreams(db: AsyncSession, host: OpnsenseHost) -> DnsUpstreams:
    """The configured upstreams (from the cached inventory) with what the infra cache of Unbound knows about them. The infra cache is read at most
    every UPSTREAMS_CACHE_SECONDS per firewall; a reading that failed is remembered for that time too (the page is not a way to hammer it)."""
    key = str(host.id)
    hit = _upstreams_cache.get(key)
    if hit is not None and time.monotonic() - hit[0] < UPSTREAMS_CACHE_SECONDS:
        return hit[1]
    dns = await dns_inventory.get(db, host)
    configured = [(f.server, f.kind, f.domain, f.port) for f in dns.forwards if f.enabled and _address(f.server)][:MAX_UPSTREAMS]
    if not configured:
        # no forward could be read (the inventory failed) is not "none are configured"; and nothing is remembered then: the inventory is the cache
        return DnsUpstreams(host_id=host.id, status="unavailable" if dns.error and not dns.forwards else "none")
    try:
        answer = await opnsense_client.unbound_dumpinfra(host)
        result = DnsUpstreams(host_id=host.id, status="ok", rows=parse_dumpinfra(answer, configured))
    except OpnsenseAPIError:
        result = DnsUpstreams(host_id=host.id, status="unavailable")
    _upstreams_cache[key] = (time.monotonic(), result)
    if len(_upstreams_cache) > 500:
        for old in sorted(_upstreams_cache, key=lambda k: _upstreams_cache[k][0])[:250]:
            _upstreams_cache.pop(old, None)
    return result


# ── effective local data ─────────────────────────────────────────────────────────────────────────────────────────

def parse_localdata(answer, q: str) -> DnsLocalData:
    """The rows whose name or value contains `q` (case does not matter), at most LOCALDATA_MAX_ROWS; `total` counts the matches before the cut."""
    needle = (q or "").strip().lower()
    rows = answer.get("data") if isinstance(answer, dict) else None
    matched = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        name, value = text_clean(row.get("name"), 255), text_clean(row.get("value"), 512)
        if needle and needle not in name.lower() and needle not in value.lower():
            continue
        matched.append(DnsLocalRow(name=name, ttl=text_clean(row.get("ttl"), 16), rrtype=text_clean(row.get("rrtype"), 16), value=value))
    return DnsLocalData(rows=matched[:LOCALDATA_MAX_ROWS], total=len(matched), truncated=len(matched) > LOCALDATA_MAX_ROWS)


async def localdata(host: OpnsenseHost, q: str) -> DnsLocalData:
    """Raises OpnsenseAPIError when the firewall refuses or does not answer (the route turns it into the usual upstream error). Audited: who looked at
    which firewall and how many rows came back, never the rows and never `q`."""
    result = parse_localdata(await opnsense_client.unbound_listlocaldata(host), q)
    await audit_service.persist(kind="dns", action="localdata.view", host_id=str(host.id), host_name=host.name, status="ok",
                                details={"rows": len(result.rows), "total": result.total, "filtered": bool((q or "").strip())})
    return result
