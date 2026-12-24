"""Plugin inventory of the firewalls and its comparison inside an HA pair and across the fleet (1.46, package P2, A6a). Read only.

Source: `GET core/firmware/info` (FirmwareController::infoAction, opnsense/core master, read 2026-12-16; the same call the firmware card already makes,
privilege "System: Firmware" = `page-system-firmware-manualupdate`, ACL.xml `api/core/firmware/*`). Its answer holds two lists:

* `package`: every installed and every available package (local and remote catalogue merged by name),
* `plugin`:  the packages named `os-*` (installed ones and, from the remote catalogue, the available ones) plus an entry for every plugin the
  configuration lists (`system.firmware.plugins`) that is not installed. Fields: name, version, comment, flatsize, locked, automatic, license,
  repository, origin, provided, installed, configured, path, tier; an empty value comes as "N/A". `installed` is "1" for the local package.

What is kept: an entry that is installed or configured, with name, version, comment, locked, repository. An available plugin that is neither is not an
inventory entry and is dropped. When the answer has no `plugin` list (an older release) the `os-*` entries of `package` are used. Nothing is written,
nothing is stored in the database: the answer is cached in the process (300 s, 60 s after a failure) and "refresh" reads again, at most every 30 s.

No cheaper source exists (checked in opnsense/core master, 2026-12-17): `infoAction` runs the configd actions `firmware remote` (asks the package mirror,
`actions_firmware.conf` [remote] -> `launcher.sh -u query remote`) and `firmware local`; the other actions of FirmwareController (`status`, `details/<pkg>`,
`running`, `upgradestatus`, `audit`, `health`, `connection`) list no installed packages. A firewall that cannot reach the mirror therefore answers `info`
slowly or not at all (a timeout here, live test B on a firewall without DNS: 121 s). The cause is reported ("reason"), the time limit is not raised.

UNCHECKED live: the exact field values of 26.7 (`locked`, `configured` on a package that is installed as a dependency).
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.schemas.plugin_inventory import (
    PairFinding, PairFindingHost, PluginCell, PluginFleet, PluginHost, PluginRow, ReadReason, ReadStatus,
)
from app.services import opnsense_client
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError
from app.services.text_clean import text_clean

PRIVILEGE = "page-system-firmware-manualupdate"
CACHE_SECONDS = 300
CACHE_SECONDS_FAILED = 60
FRESH_THROTTLE_SECONDS = 30
MAX_PLUGINS = 400                 # per firewall; the plugin catalogue has about 150 entries
CONCURRENCY = 6                   # firewalls read at the same time


@dataclass
class Entry:
    name: str
    version: str = ""
    comment: str = ""
    installed: bool = False
    configured: bool = False
    locked: bool = False
    repository: str = ""


@dataclass
class CatalogueEntry:
    """A plugin of the package catalogue of one firewall (installed or only available): what a plugin job shows before it installs (B-4)."""
    name: str
    version: str = ""
    comment: str = ""
    flatsize: str = ""
    tier: str = ""
    repository: str = ""


@dataclass
class Read:
    host_id: str
    host_name: str
    cluster_name: str | None
    status: ReadStatus
    entries: dict[str, Entry] = field(default_factory=dict)
    fetched_at: datetime | None = None
    reason: ReadReason | None = None
    catalogue: dict[str, CatalogueEntry] = field(default_factory=dict)     # every os-* package the firewall knows, from the SAME answer (1.47, B-4)
    product_version: str = ""


def _flag(value) -> bool:
    return str(value).strip().lower() in ("1", "yes", "true")


def _text(value, limit: int) -> str:
    cleaned = text_clean(value, limit)
    return "" if cleaned.upper() == "N/A" else cleaned


def _entry(row: dict) -> Entry | None:
    name = text_clean(row.get("name"), 128)
    if not name or name.upper() == "N/A":
        return None
    installed, configured = _flag(row.get("installed")), _flag(row.get("configured"))
    if not (installed or configured):
        return None
    return Entry(name=name, version=_text(row.get("version"), 64) if installed else "", comment=_text(row.get("comment"), 160),
                 installed=installed, configured=configured, locked=_flag(row.get("locked")), repository=_text(row.get("repository"), 64))


def parse_plugins(info) -> dict[str, Entry] | None:
    """The inventory out of a `core/firmware/info` answer; None when the answer cannot be used (not an object, no list at all)."""
    if not isinstance(info, dict):
        return None
    rows = info.get("plugin")
    if not isinstance(rows, list):
        rows = [r for r in (info.get("package") or []) if isinstance(r, dict) and str(r.get("name", "")).startswith("os-")] if isinstance(info.get("package"), list) else None
    if rows is None:
        return None
    out: dict[str, Entry] = {}
    for row in rows:
        entry = _entry(row) if isinstance(row, dict) else None
        if entry is not None and len(out) < MAX_PLUGINS:
            out[entry.name] = entry
    return out


def _plugin_rows(info) -> list | None:
    if not isinstance(info, dict):
        return None
    rows = info.get("plugin")
    if not isinstance(rows, list):
        rows = [r for r in (info.get("package") or []) if isinstance(r, dict) and str(r.get("name", "")).startswith("os-")] if isinstance(info.get("package"), list) else None
    return rows


def parse_catalogue(info) -> dict[str, CatalogueEntry]:
    """Every `os-*` plugin of a `core/firmware/info` answer, installed or only available (name, version, comment, size, tier, repository). The inventory keeps
    only what is installed or configured; the plugin jobs (1.47, B-4) need the rest to say which version a firewall would get. Empty when there is no list."""
    out: dict[str, CatalogueEntry] = {}
    for row in _plugin_rows(info) or []:
        if not isinstance(row, dict):
            continue
        name = text_clean(row.get("name"), 128)
        if not name.startswith("os-") or len(out) >= MAX_PLUGINS:
            continue
        out[name] = CatalogueEntry(name=name, version=_text(row.get("version"), 64), comment=_text(row.get("comment"), 160), flatsize=_text(row.get("flatsize"), 32),
                                   tier=_text(row.get("tier"), 8), repository=_text(row.get("repository"), 64))
    return out


def product_version_of(info) -> str:
    return text_clean(info.get("product_version"), 64) if isinstance(info, dict) else ""


# ── reading with a cache ─────────────────────────────────────────────────────────────────────────────────────────

_cache: dict[str, tuple[float, Read]] = {}
# The last answer that was READ (status ok) of each firewall, kept after the 300 s of the cache are over. A firewall that cannot reach the package mirror answers
# `info` slowly or not at all, so the cache (and then the plugin job preview) would know nothing about it; lock, unlock and remove need no mirror and work from
# this last-known state (1.47 B-4, live test D finding 9). Never used to decide an install, never used by the proof of a step.
_last_ok: dict[str, tuple[float, Read]] = {}
LAST_KNOWN_SECONDS = 24 * 3600
_fresh_claims: dict[str, float] = {}


def _now() -> float:
    return time.monotonic()


MAX_FRESH_CLAIMS = 500            # the table of ``claim_fresh`` never grows past this (P12 N5)


def claim_fresh(scope: str) -> bool:
    """True when a refresh may go through (at most one per scope every 30 s); the caller falls back to the cache otherwise, without an error.
    The scopes are made of known cluster names only (``fleet`` asks for none that has no firewall), and old claims are dropped when the table
    gets long, so nobody can fill it."""
    now = _now()
    if now - _fresh_claims.get(scope, -1e9) < FRESH_THROTTLE_SECONDS:
        return False
    if len(_fresh_claims) >= MAX_FRESH_CLAIMS:
        for old in [k for k, taken in _fresh_claims.items() if now - taken >= FRESH_THROTTLE_SECONDS]:
            _fresh_claims.pop(old, None)
        if len(_fresh_claims) >= MAX_FRESH_CLAIMS:
            return False          # still full of recent claims: refuse the refresh (the cache answers)
    _fresh_claims[scope] = now
    return True


_locks: dict[str, asyncio.Lock] = {}


async def single_flight_read(cache: dict, scope: str, host: OpnsenseHost, fresh: bool, read):
    """The cached read of one firewall, shared by everybody who asks at the same time (P12 N5): while one request reads, the others wait for it and
    take its result instead of reading the firewall again (also when they asked for a fresh read: what was read after they asked is fresh enough).
    ``cache`` maps the host id to (time read, result); a result carries ``status``, ``cluster_name`` and ``host_name``."""
    key = str(host.id)
    asked = _now()

    def current(allow_old: bool):
        hit = cache.get(key)
        if not hit or hit[1].cluster_name != host.cluster_name or hit[1].host_name != host.name:
            return None
        if hit[0] > asked:
            return hit[1]
        if allow_old and _now() - hit[0] < (CACHE_SECONDS if hit[1].status == "ok" and not getattr(hit[1], "partial", False) else CACHE_SECONDS_FAILED):
            return hit[1]
        return None

    found = current(not fresh)
    if found is not None:
        return found
    async with _locks.setdefault(f"{scope}:{key}", asyncio.Lock()):
        found = current(not fresh)
        if found is not None:
            return found
        result = await read(host)
        cache[key] = (_now(), result)
        return result


async def read_host(host: OpnsenseHost, fresh: bool = False) -> Read:
    return await single_flight_read(_cache, "plugins", host, fresh, _read)


def read_reason(exc: OpnsenseAPIError) -> ReadReason:
    """Why a read failed, from the error the client raised (its `__cause__` is the httpx error): a read/write timeout = the firewall was reached but did
    not answer in time, a connect error or connect timeout = not reached, anything else = it answered with an error."""
    cause = exc.__cause__
    if isinstance(cause, (httpx.ConnectError, httpx.ConnectTimeout)):
        return "connect"
    if isinstance(cause, httpx.TimeoutException):
        return "timeout"
    return "http" if getattr(exc, "status", None) else "unusable"


async def _read(host: OpnsenseHost) -> Read:
    result = Read(host_id=str(host.id), host_name=host.name, cluster_name=host.cluster_name, status="unavailable", reason="unusable")
    try:
        info = await opnsense_client.get_firmware_info(host)
        entries = parse_plugins(info)
        if entries is not None:
            result.status, result.entries, result.fetched_at, result.reason = "ok", entries, datetime.now(timezone.utc), None
            result.catalogue, result.product_version = parse_catalogue(info), product_version_of(info)
            _last_ok[str(host.id)] = (_now(), result)
    except OpnsenseForbiddenError:
        result.status, result.reason = "forbidden", None
    except OpnsenseAPIError as exc:
        result.reason = read_reason(exc)
    return result


def cached_read(host: OpnsenseHost) -> Read | None:
    """What this process read of the firewall's plugins last, if it is still current; never asks the firewall (the plugin jobs use it for the draft, so that making a
    draft does not wait for a slow `info`)."""
    hit = _cache.get(str(host.id))
    if hit is None or hit[1].cluster_name != host.cluster_name or hit[1].host_name != host.name:
        return None
    return hit[1] if _now() - hit[0] < (CACHE_SECONDS if hit[1].status == "ok" else CACHE_SECONDS_FAILED) else None


def last_known_read(host: OpnsenseHost) -> Read | None:
    """The last READ plugin list of the firewall (at most a day old, same name and cluster), or None. For the plugin job preview only: see ``_last_ok``."""
    hit = _last_ok.get(str(host.id))
    if hit is None or hit[1].cluster_name != host.cluster_name or hit[1].host_name != host.name:
        return None
    return hit[1] if _now() - hit[0] < LAST_KNOWN_SECONDS else None


def forget(host_id) -> None:
    _cache.pop(str(host_id), None)
    _last_ok.pop(str(host_id), None)
    _locks.pop(f"plugins:{host_id}", None)


# ── comparison (pure) ────────────────────────────────────────────────────────────────────────────────────────────

def _cell(read: Read, name: str) -> PluginCell:
    if read.status != "ok":
        return PluginCell(state="unknown")
    entry = read.entries.get(name)
    if entry is None:
        return PluginCell(state="absent")
    if entry.installed:
        return PluginCell(state="installed", version=entry.version, locked=entry.locked)
    return PluginCell(state="configured_missing")


def compare(reads: list[Read]) -> tuple[list[PluginRow], list[PairFinding]]:
    names = sorted({n for r in reads if r.status == "ok" for n in r.entries}, key=str.casefold)
    clusters: dict[str, list[Read]] = {}
    for r in reads:
        if r.cluster_name:
            clusters.setdefault(r.cluster_name, []).append(r)
    clusters = {c: members for c, members in clusters.items() if len(members) >= 2}

    findings: list[PairFinding] = []
    for cluster, members in sorted(clusters.items()):
        unreadable = [m for m in members if m.status != "ok"]
        if unreadable:
            findings.append(PairFinding(cluster_name=cluster, kind="unreadable", hosts=[
                PairFindingHost(host_id=m.host_id, host_name=m.host_name, state="unknown") for m in unreadable]))

    rows: list[PluginRow] = []
    for name in names:
        cells = {r.host_id: _cell(r, name) for r in reads}
        comment = next((r.entries[name].comment for r in reads if name in r.entries and r.entries[name].comment), "")
        flags: list[str] = []
        pair_version = False
        for cluster, members in sorted(clusters.items()):
            readable = [m for m in members if m.status == "ok"]
            if len(readable) < 2:
                continue
            states = [cells[m.host_id] for m in readable]
            on = [c for c in states if c.state == "installed"]
            kind = None
            if on and len(on) < len(states):
                kind = "missing"
                flags.append("pair_missing")
            elif on and len({c.version for c in on}) > 1:
                kind = "version"
                pair_version = True
                flags.append("pair_version")
            elif on and len({c.locked for c in on}) > 1:
                kind = "locked"
                flags.append("pair_locked")
            if kind:
                findings.append(PairFinding(cluster_name=cluster, kind=kind, plugin=name, hosts=[
                    PairFindingHost(host_id=m.host_id, host_name=m.host_name, state=cells[m.host_id].state, version=cells[m.host_id].version,
                                    locked=cells[m.host_id].locked) for m in readable]))
        installed_versions = {c.version for c in cells.values() if c.state == "installed"}
        if len(installed_versions) > 1 and not pair_version:
            flags.append("fleet_version")
        if any(c.state == "configured_missing" for c in cells.values()):
            flags.append("configured_missing")
        rows.append(PluginRow(name=name, comment=comment, cells=cells, flags=list(dict.fromkeys(flags))))
    return rows, findings


# ── the fleet ────────────────────────────────────────────────────────────────────────────────────────────────────

async def enabled_hosts(db: AsyncSession, cluster: str | None = None) -> list[OpnsenseHost]:
    query = select(OpnsenseHost).where(OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name)
    if cluster:
        query = query.where(OpnsenseHost.cluster_name == cluster)
    return list((await db.scalars(query)).all())


async def gather_limited(items, call) -> list:
    gate = asyncio.Semaphore(CONCURRENCY)

    async def one(item):
        async with gate:
            return await call(item)
    return await asyncio.gather(*(one(i) for i in items))


async def fleet(db: AsyncSession, cluster: str | None = None, fresh: bool = False) -> PluginFleet:
    hosts = await enabled_hosts(db, cluster)
    if fresh and (not hosts or not claim_fresh(f"plugins:{cluster or '*'}")):      # no firewall in the cluster: nothing to refresh and no claim to keep
        fresh = False
    reads = await gather_limited(hosts, lambda h: read_host(h, fresh=fresh))
    rows, findings = compare(list(reads))
    return PluginFleet(
        hosts=[PluginHost(host_id=r.host_id, host_name=r.host_name, cluster_name=r.cluster_name, status=r.status,
                          privilege=PRIVILEGE if r.status == "forbidden" else None, reason=r.reason if r.status == "unavailable" else None,
                          fetched_at=r.fetched_at,
                          installed=sum(1 for e in r.entries.values() if e.installed)) for r in reads],
        plugins=rows, findings=findings, privilege=PRIVILEGE)
