"""Does this alias still fit into the firewall's pf tables? (R19-S, docs/DESIGN-CAPACITY-LIFECYCLE.md part A)

pf has one hard, readable limit that an OPNexus change can hit: the number of table entries over ALL alias tables together
(``get_table_size``: ``size`` = limit, ``used`` = what is in the tables now, ``details.<table>.count`` per table). Every alias except a
port alias is a table, and a nested alias is loaded into every table that contains it. Only the alias rollout adds table entries,
so that is the only place that asks (no check for rules, no rule count, no memory: the firewall gives no number for them).

The answer per firewall (never a guess):

* ``exceeds``  the entries that are SURE to be there (literals and fully resolvable nested aliases) are already above the limit:
               the firewall would not load the table. The rollout is refused, there is no override (it would only end in an error
               and a rollback).
* ``tight``    the estimate reaches the warning share (default 80 %) of the limit: a hint with the numbers, never blocking.
* ``unknown``  parts cannot be counted (FQDN, URL/GeoIP tables, ...) AND even the sure part is above the warning share.
* ``none``     nothing to say.

A firewall that cannot be read (403, timeout, a limit of 0, a broken answer) is ``unavailable``: a quiet note, never a blocker.
Reading only; the check never writes to a firewall.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import time
from dataclasses import dataclass, field

import httpx

from app import runtime_settings
from app.errors import ErrorCode, api_error
from app.models.alias import FirewallAlias
from app.models.host import OpnsenseHost
from app.services import alias_content, audit_service, opnsense_client, variables_service
from app.services.alias_deploy_service import _build_payload, uses_site_variables
from app.services.opnsense_client import OpnsenseForbiddenError

logger = logging.getLogger(__name__)

CACHE_SECONDS = 60
MAX_ALIAS_DEPTH = 10          # same limit as rule_analysis/resolve.py
AUDIT_KEY = "capacity"        # key in the audit context: picked up by the request entry of a refused or hinted rollout
ADDRESS_TYPES = {"host", "network", "networkgroup"}      # content that OPNexus can read and count
NOT_A_TABLE = {"port"}                                   # port aliases are pf macros: they take no table entries
RANK = {"none": 0, "unknown": 1, "tight": 2, "exceeds": 3}


# ── Reading the firewall ─────────────────────────────────────────────────────────────────────────────────────

class Unavailable(Exception):
    """The capacity of this firewall cannot be read; ``reason`` is forbidden | timeout | unreadable | limit_zero."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Capacity:
    limit: int                                   # size: table entries over all tables together
    used: int
    tables: dict[str, int]                       # table name -> entries now
    states: dict[str, int] | None = None         # {"current": n, "limit": n}; None = not readable (it is only shown, never judged)


_CAPACITY_CACHE: dict[str, tuple[float, Capacity]] = {}
_ALIAS_CACHE: dict[str, tuple[float, dict[str, dict] | None]] = {}


def clear_cache() -> None:
    _CAPACITY_CACHE.clear()
    _ALIAS_CACHE.clear()


def _cached(cache: dict, host: OpnsenseHost):
    entry = cache.get(str(host.id))
    # A copy is only reused while no write to the firewall ended after reading started (same rule as rule_analysis/context.py).
    if entry and time.monotonic() - entry[0] < CACHE_SECONDS and entry[0] > opnsense_client.last_write(host):
        return entry
    return None


def _whole_number(value) -> int | None:
    """A count as the firewall writes it (int or digit string); anything else is not a number."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _parse_states(data) -> dict[str, int] | None:
    if not isinstance(data, dict):
        return None
    current, limit = _whole_number(data.get("current")), _whole_number(data.get("limit"))
    return None if current is None or limit is None else {"current": current, "limit": limit}


def _parse_tables(data) -> Capacity:
    if not isinstance(data, dict):
        raise Unavailable("unreadable")
    size, used = _whole_number(data.get("size")), _whole_number(data.get("used"))
    if size is None or used is None:
        raise Unavailable("unreadable")                  # {"result": "failed"} and anything else that is not the documented shape
    if size <= 0:
        raise Unavailable("limit_zero")                  # the firewall's script starts with 0: that is a failed read, never a limit
    tables: dict[str, int] = {}
    details = data.get("details")
    for name, row in (details.items() if isinstance(details, dict) else []):
        count = _whole_number(row.get("count")) if isinstance(row, dict) else None
        if count is not None:
            tables[str(name)] = count
    return Capacity(limit=size, used=used, tables=tables)


def _why(exc: Exception) -> str:
    if isinstance(exc, OpnsenseForbiddenError):
        return "forbidden"
    return "timeout" if isinstance(exc.__cause__, httpx.TimeoutException) else "unreadable"


async def read_capacity(host: OpnsenseHost, *, fresh: bool = False) -> Capacity:
    """The table limit/usage and the states of one firewall (two GETs). Raises ``Unavailable``. ``fresh``: read again instead of
    using the copy of the last minute (the check that guards a real rollout). The states are only shown: failing to read them
    changes nothing about the verdict."""
    if not fresh and (hit := _cached(_CAPACITY_CACHE, host)):
        return hit[1]
    started = time.monotonic()
    tables, states = await asyncio.gather(opnsense_client.get_table_size(host), opnsense_client.get_pf_states(host),
                                          return_exceptions=True)
    if isinstance(tables, BaseException):
        if not isinstance(tables, Exception):
            raise tables                                 # cancelled: not ours to swallow
        raise Unavailable(_why(tables)) from tables
    parsed = _parse_tables(tables)
    capacity = Capacity(parsed.limit, parsed.used, parsed.tables, None if isinstance(states, BaseException) else _parse_states(states))
    _CAPACITY_CACHE[str(host.id)] = (started, capacity)
    return capacity


async def read_aliases(host: OpnsenseHost, *, fresh: bool = False) -> dict[str, dict] | None:
    """The aliases the firewall has (name -> row), or None when they cannot be read (then nothing nested is known)."""
    if not fresh and (hit := _cached(_ALIAS_CACHE, host)):
        return hit[1]
    started = time.monotonic()
    try:
        data = await opnsense_client.search_all_aliases(host)
        rows = data.get("rows") if isinstance(data, dict) else None
        aliases = None if not isinstance(rows, list) else {str(r["name"]): r for r in rows if isinstance(r, dict) and r.get("name")}
    except Exception as exc:  # noqa: BLE001 - optional source: the check gets less certain, it does not fail
        logger.info("Capacity check: aliases of %s not readable: %s", host.name, exc)
        aliases = None
    _ALIAS_CACHE[str(host.id)] = (started, aliases)
    return aliases


# ── Counting ─────────────────────────────────────────────────────────────────────────────────────────────────

@dataclass
class Count:
    """What one table will hold. ``literals`` are entries that are SURE to be there (unique strings, like the firewall counts them);
    ``extra`` is the estimate of what cannot be counted for sure; ``reasons`` says why something is unclear."""
    literals: set[str] = field(default_factory=set)
    extra: int = 0
    reasons: list[str] = field(default_factory=list)
    guessless: bool = False                      # a part has no number at all (not even a stand-in): there is no estimate

    @property
    def minimum(self) -> int:
        return len(self.literals)

    @property
    def estimate(self) -> int | None:
        return None if self.guessless else len(self.literals) + self.extra

    @property
    def unclear(self) -> bool:
        return bool(self.reasons)

    def note(self, reason: str) -> None:
        if reason not in self.reasons:
            self.reasons.append(reason)


def entries(content: str) -> list[str]:
    """The entries of an alias, split like the rule analysis does (newline or comma)."""
    return [e.strip() for e in re.split(r"[\n,]", str(content or "")) if e.strip()]


def _is_literal(token: str) -> bool:
    try:
        ipaddress.ip_network(token, strict=False)
        return True
    except ValueError:
        return False


def _range_size(token: str) -> int | None:
    """How many networks an address range ``a-b`` stands for (summarised like the firewall does), None if it is no range."""
    low, sep, high = token.partition("-")
    if not sep:
        return None
    try:
        first, last = ipaddress.ip_address(low.strip()), ipaddress.ip_address(high.strip())
        return len(list(ipaddress.summarize_address_range(first, last)))
    except (ValueError, TypeError):
        return None


def _is_enabled(row: dict) -> bool:
    return str(row.get("enabled", "1")).strip().lower() not in ("0", "false", "")


def count_table(name: str, rows: dict[str, dict], today: dict[str, int], count: Count | None = None, *, depth: int = 0,
                seen: tuple[str, ...] = (), steady: bool = False) -> Count:
    """What the table ``name`` holds once ``rows`` (the firewall's aliases, with the new alias in place) are loaded: the union of its
    own entries and those of every alias it names, recursively. ``today`` = entries per table now (the stand-in for what OPNexus
    cannot read: URL tables, GeoIP, ASN, MAC). ``steady``: ``name`` is such an alias and its content does not change."""
    count = count or Count()
    row = rows.get(name)
    if row is None:
        count.note("unresolvable_nested")
        count.guessless = True
        return count
    if name in seen or depth > MAX_ALIAS_DEPTH:
        count.note("unresolvable_nested")                # a cycle or too deep: nobody can say what that is
        count.guessless = True
        return count
    kind = str(row.get("type") or "").lower()
    if not _is_enabled(row):
        if depth:                                        # a disabled alias is loaded as an empty table; what a parent takes from it is not told
            count.note("nested_disabled")
        return count
    if kind in NOT_A_TABLE:
        return count
    if kind not in ADDRESS_TYPES:
        # url, urltable, geoip, asn, mac, external, dynamic ...: the firewall resolves the content, OPNexus cannot.
        count.note("dynamic_type")
        if depth or steady:
            count.extra += today.get(name, 0)            # today's number is the best stand-in (and exact while nothing changes)
        else:
            count.guessless = True                       # the alias itself is new or its content changed: nothing to go by
        return count
    for token in entries(str(row.get("content") or "")):
        negated = token.startswith("!")
        bare = token[1:].strip() if negated else token
        if _is_literal(bare):
            count.literals.add(token)                    # "!" entries are entries, "10.0.0.1" and "10.0.0.1/32" are two
        elif (size := _range_size(bare)) is not None:
            count.extra += size                          # the expansion is the firewall's: more than a proven lower bound
            count.note("range")
        elif bare in rows and not negated:
            count_table(bare, rows, today, count, depth=depth + 1, seen=(*seen, name))
        elif bare in rows:
            count.note("unresolvable_nested")            # "!alias": no way to tell what is left
            count.guessless = True
        elif "." in bare or ":" in bare:
            count.extra += 1                             # a name: the firewall resolves it, one entry is the usual result
            count.note("fqdn")
        else:
            count.note("unresolvable_nested")            # a name nobody knows (not on the firewall yet?)
            count.guessless = True
    return count


def contained_in(name: str, rows: dict[str, dict]) -> set[str]:
    """Every alias whose content names ``name``, directly or through other aliases (their tables grow with it). A cycle does not
    loop: an alias is taken once, and the chain is followed MAX_ALIAS_DEPTH steps at most (what lies deeper is "unclear" anyway)."""
    parents = {other: {e[1:].strip() if e.startswith("!") else e for e in entries(str(row.get("content") or ""))}
               for other, row in rows.items() if str(row.get("type") or "").lower() in ADDRESS_TYPES}
    found: set[str] = set()
    frontier = {name}
    for _ in range(MAX_ALIAS_DEPTH):
        frontier = {other for other, names in parents.items() if names & frontier and other not in found and other != name}
        if not frontier:
            break
        found |= frontier
    return found


# ── The verdict ──────────────────────────────────────────────────────────────────────────────────────────────

def warn_percent() -> int:
    return int(runtime_settings.value("capacity_warn_percent"))


def verdict(limit: int, after_min: int, after_estimate: int | None, unclear: bool, *, warn: int | None = None) -> str:
    """exceeds | tight | unknown | none (see the module text). Integer arithmetic only: no rounding at the border.
    ``after_estimate`` None = there is no estimate (a part has no number at all)."""
    warn = warn_percent() if warn is None else warn
    if after_min > limit:
        return "exceeds"
    if after_estimate is not None and after_estimate * 100 >= warn * limit:
        return "tight"
    if unclear and after_min * 100 >= warn * limit:
        return "unknown"
    return "none"


def new_result(host: OpnsenseHost, status: str = "ok", **more) -> dict:
    return {"host_id": str(host.id), "host_name": host.name, "status": status, "risk": "none", "limit": None, "used": None,
            "after_min": None, "after_estimate": None, "states": None, "findings": [], **more}


def assess(host: OpnsenseHost, alias_name: str, payload: dict, capacity: Capacity, rows: dict[str, dict] | None,
           *, previous_name: str | None = None, warn: int | None = None) -> dict:
    """One host: the numbers after the alias ``payload`` is rolled out. ``rows`` = the firewall's aliases (None = not readable)."""
    kind = str(payload.get("type") or "").lower()
    result = new_result(host, limit=capacity.limit, used=capacity.used, states=capacity.states)
    if kind in NOT_A_TABLE:
        return {**result, "status": "not_applicable"}
    live = dict(rows or {})
    live[alias_name] = {"name": alias_name, "type": kind, "content": payload.get("content", ""), "enabled": payload.get("enabled", "1")}
    affected = [alias_name, *sorted(contained_in(alias_name, live))] if rows is not None else [alias_name]
    # A renamed alias leaves its old table behind (it is gone after the rollout).
    gone = [previous_name] if previous_name and previous_name != alias_name and previous_name in capacity.tables else []

    now_total = sum(capacity.tables.get(n, 0) for n in [*affected, *gone])
    after_min, after_est = 0, 0
    unclear = rows is None
    findings = []
    if rows is None:
        findings.append({"table": alias_name, "now": capacity.tables.get(alias_name, 0), "after_min": 0, "after_estimate": None,
                         "reason": "aliases_unreadable"})
    own_before = (rows or {}).get(alias_name)
    steady = own_before is not None and str(own_before.get("type") or "").lower() == kind \
        and alias_content.same(own_before.get("content"), payload.get("content")) and _is_enabled(own_before)
    for name in affected:
        today = capacity.tables.get(name, 0)
        count = count_table(name, live, capacity.tables, steady=steady and name == alias_name)
        after_min += count.minimum
        after_est = None if after_est is None or count.estimate is None else after_est + count.estimate
        unclear = unclear or count.unclear
        if count.unclear or name != alias_name or today != count.estimate:
            findings.append({"table": name, "now": today, "after_min": count.minimum, "after_estimate": count.estimate,
                             "reason": "nested_in" if name != alias_name else (count.reasons[0] if count.reasons else "own")})
    result["after_min"] = max(capacity.used - now_total + after_min, 0)
    result["after_estimate"] = None if after_est is None or rows is None else max(capacity.used - now_total + after_est, 0)
    result["risk"] = verdict(capacity.limit, result["after_min"], result["after_estimate"], unclear, warn=warn)
    result["findings"] = findings[:8]
    result["warn_percent"] = warn_percent() if warn is None else warn
    return result


async def check_host(host: OpnsenseHost, alias: FirewallAlias, *, fresh: bool = False) -> dict:
    try:
        payload = _build_payload(alias, host)
    except variables_service.MissingVariables:
        return new_result(host, "skipped")              # a site variable has no value there: nothing is pushed either
    # Nothing is written to a firewall that already has exactly this alias (alias_deploy_service._deploy_to_host): nothing to check.
    # An alias with site variables is written again when the firewall no longer holds it, so it is judged like a change.
    for deployment in getattr(alias, "deployments", []) or []:
        if (deployment.host_id == host.id and deployment.status in ("success", "reverted") and deployment.last_payload == payload
                and not uses_site_variables(alias)):
            return new_result(host, "not_applicable", reason="unchanged")
    try:
        capacity = await read_capacity(host, fresh=fresh)
    except Unavailable as exc:
        return new_result(host, "unavailable", reason=exc.reason)
    except Exception as exc:  # noqa: BLE001 - a hint must never fail the preview
        logger.info("Capacity check on %s not possible: %s", host.name, exc)
        return new_result(host, "unavailable", reason="unreadable")
    try:
        rows = await read_aliases(host, fresh=fresh)
        previous = None
        for deployment in getattr(alias, "deployments", []) or []:
            if deployment.host_id == host.id and isinstance(deployment.last_payload, dict):
                previous = deployment.last_payload.get("name")
        return assess(host, str(payload.get("name") or alias.name), payload, capacity, rows, previous_name=previous)
    except Exception as exc:  # noqa: BLE001
        logger.info("Capacity check on %s failed: %s", host.name, exc, exc_info=True)
        return new_result(host, "unavailable", reason="unreadable")


def combine(results: list[dict]) -> dict:
    """The answer for a list of hosts: the worst risk wins."""
    worst = max((r["risk"] for r in results), key=RANK.__getitem__, default="none")
    return {"hosts": results, "risk": worst}


async def check_alias(db, alias: FirewallAlias, hosts: list[OpnsenseHost], *, fresh: bool = False) -> dict:
    """The check for a list of hosts (the ones the alias is rolled out to). Every firewall is read on its own: the limit and what the
    built-in tables hold differ between the nodes of a CARP pair."""
    return combine(list(await asyncio.gather(*(check_host(h, alias, fresh=fresh) for h in hosts))))


# ── Refusing ─────────────────────────────────────────────────────────────────────────────────────────────────

def clear_audit() -> None:
    ctx = audit_service.context.get()
    if ctx is not None:
        ctx.pop(AUDIT_KEY, None)


def enforce(check: dict) -> None:
    """Refuse (409 CAPACITY_EXCEEDED) when a firewall would surely not hold the alias; no override. The numbers of every firewall that
    has something to say go into the audit context (``details.capacity`` of the request entry), also when the rollout goes through."""
    clear_audit()
    noteworthy = [h for h in check.get("hosts", []) if h["risk"] in ("exceeds", "tight")]
    ctx = audit_service.context.get()
    if noteworthy and ctx is not None:
        ctx[AUDIT_KEY] = [{k: h[k] for k in ("host_name", "risk", "limit", "used", "after_min", "after_estimate")} for h in noteworthy]
    over = [h for h in check.get("hosts", []) if h["risk"] == "exceeds"]
    if over:
        worst = max(over, key=lambda h: h["after_min"] / h["limit"])
        raise api_error(409, ErrorCode.CAPACITY_EXCEEDED, host=", ".join(h["host_name"] for h in over),
                        limit=worst["limit"], after=worst["after_min"])


async def enforce_alias(db, alias: FirewallAlias, hosts: list[OpnsenseHost]) -> dict:
    """What the alias rollout calls: read every target afresh, refuse a sure overflow, return the answer."""
    check = await check_alias(db, alias, hosts, fresh=True)
    enforce(check)
    return check


# ── The capacity card of one firewall (R19-3) ────────────────────────────────────────────────────────────────

TOP_TABLES = 5


async def host_capacity(host: OpnsenseHost) -> dict:
    """What the host page shows: entries used / limit, states, the largest tables. Read on demand, never stored."""
    try:
        capacity = await read_capacity(host, fresh=True)
    except Unavailable as exc:
        return {"status": "unavailable", "reason": exc.reason}
    except Exception as exc:  # noqa: BLE001
        logger.info("Capacity of %s not readable: %s", host.name, exc)
        return {"status": "unavailable", "reason": "unreadable"}
    top = sorted(capacity.tables.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_TABLES]
    return {"status": "ok", "reason": None,
            "tables": {"used": capacity.used, "limit": capacity.limit, "percent": round(capacity.used * 100 / capacity.limit, 1)},
            "states": capacity.states,
            "largest": [{"name": n, "count": c} for n, c in top if c > 0]}
