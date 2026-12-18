"""DNS inventory (1.44, WP-12a): everything Unbound (and the DNS side of dnsmasq) holds on a firewall, cached per host.

Read side only: nothing here writes to a firewall. One `GET /unbound/settings/get` per firewall delivers the whole model; the answer is cut down
to a whitelist (`parse_settings`) before it is stored in `network_inventory` (area "dns"), so no field that is not listed ever reaches the
database: blocklists keep counts and the selected list ids, never URLs or domains.

Where it runs
  * the leader job `refresh_all` (main.py, gate "network-inventory", every 15 minutes, firewall after firewall, enabled ones only),
  * `refresh_host` for the "Update now" button (throttled: a firewall read less than 60 s ago, or tried less than 60 s ago, is answered from
    the cache, not an error),
  * `get` for the pages: the cached copy, read live once when there is none.

Limits (1.44 Phase 2, P2-01, Q7-06): every text is cleaned and cut by `text_clean` (control and bidirectional characters out, names at most 253,
descriptions and TXT data at most 255 characters), a section keeps at most `MAX_SECTION_ROWS` rows (the rest is dropped and the section is listed in
`truncated`), and the JSON that would be stored may be at most `MAX_JSON_BYTES`: a bigger answer is not stored, the last copy stays and the read
is reported as `error = "too_large"`.

Fallbacks (`fetch`): an API user without the right for `settings/get` (403, or 404 on an old version) is read through the host-override search,
which the narrow Unbound right covers (source `search_fallback`, the other sections are listed in `unavailable`); an answer that arrives broken
(kernel TLS corrupts responses over ~64 KiB, plan P10) is read through the single searches for overrides, forwards and DNS over TLS.

Field names: Unbound.xml and SettingsController of OPNsense core 26.7.10 and the live answers of the lab firewalls
(tests/fixtures/opnsense_26_7/). unchecked: the shape of `aliases.alias` rows and of the blocklist lists in `settings/get` (the lab has no alias and
no blocklist; read from the model: the alias points at its host override through the selected option of `host`, the lists are CSV fields that come
as {item: {value, selected}} or as a string - both are understood).
"""
import asyncio
import json
import logging
import time
import uuid as uuid_mod
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.models.network_inventory import NetworkInventory
from app.schemas.dns import (
    DNS_SECTIONS, DnsAcl, DnsBlocklist, DnsFleetCounts, DnsFleetRow, DnsForward, DnsHostAlias, DnsmasqDns, DnsOverride, DnsRecordRow,
    DnsSettings, HostDns, HostDnsData,
)
from app.services import opnsense_client as client
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError
from app.services.text_clean import NAME_LIMIT, TEXT_LIMIT, text_clean

logger = logging.getLogger("opnexus.dns_inventory")

AREA = "dns"
THROTTLE_SECONDS = 60          # B4: "Update now" within this time answers from the cache
MAX_RECORDS = 500
MAX_SECTION_ROWS = 5000        # Q7-06: rows kept per section (overrides, aliases, forwards, ACLs, blocklists); the rest is `truncated`
MAX_LIST_ITEMS = 1000          # entries kept of one list field (networks of an ACL, source networks of a blocklist)
MAX_JSON_BYTES = 2 * 1024 * 1024   # Q7-06: what is written to `network_inventory` for one firewall
# Text of OpnsenseAmbiguousError for a response whose HTTP framing broke (opnsense_client._send); the only error that is read as "too big".
_BROKEN_FRAMING = "beschädigte HTTP-Antwort"


# ── Parsing (pure) ───────────────────────────────────────────────────────────────────────────────────────────────

def _selected(value: Any) -> list[str]:
    """Selected keys of an option field ({key: {value, selected}}, possibly grouped one level deeper); a plain string is split at commas."""
    if isinstance(value, dict):
        out: list[str] = []
        for key, option in value.items():
            if isinstance(option, dict) and "selected" in option:
                if option["selected"] and key != "":
                    out.append(text_clean(str(key), NAME_LIMIT))
            elif isinstance(option, dict):
                out.extend(_selected(option))
        return out
    if isinstance(value, str):
        return [part for part in (text_clean(part, NAME_LIMIT) for part in value.split(",")) if part]
    if isinstance(value, list):
        return [text_clean(str(part), NAME_LIMIT) for part in value if part]
    return []


def _one(value: Any, limit: int = NAME_LIMIT) -> str:
    """A single-choice field as its selected key; a plain value as text (cleaned and cut, see `text_clean`)."""
    if isinstance(value, dict):
        chosen = _selected(value)
        return chosen[0] if chosen else ""
    return "" if value is None else text_clean(str(value), limit)


def _descr(value: Any) -> str:
    """A description or the data of a TXT record: the longer limit."""
    return _one(value, TEXT_LIMIT)


def _bool(value: Any) -> bool:
    return str(_one(value)).strip().lower() in ("1", "true", "yes")


def _int(value: Any) -> int | None:
    text = _one(value).strip()
    # ASCII decimal digits only, at most 12 ("²" passes isdigit() but int() raises; int() also refuses more than 4300 digits)
    return int(text) if 0 < len(text) <= 12 and text.isascii() and text.isdecimal() else None


def _items(value: Any) -> list[str]:
    """Entries of a comma-separated list field, whichever way the firewall sent it (string, option map, list)."""
    return _selected(value)


def _rows(container: Any, name: str) -> list[tuple[str, dict]]:
    """(uuid, fields) of an ArrayField as `settings/get` sends it: {name: {uuid: {...}}}, and [] (a PHP empty array) when there is none."""
    inner = container.get(name) if isinstance(container, dict) else None
    if not isinstance(inner, dict):
        return []
    return [(text_clean(str(uuid), 64), row) for uuid, row in inner.items() if isinstance(row, dict)]


def _cap(rows: list, section: str, truncated: list[str]) -> list:
    """At most MAX_SECTION_ROWS rows of a section; a section that was cut is named in `truncated` (once)."""
    if len(rows) > MAX_SECTION_ROWS:
        if section not in truncated:
            truncated.append(section)
        return rows[:MAX_SECTION_ROWS]
    return rows


def _alias(uuid: str, row: dict) -> DnsHostAlias:
    return DnsHostAlias(uuid=uuid, enabled=_bool(row.get("enabled", "1")), hostname=_one(row.get("hostname")), domain=_one(row.get("domain")),
                        description=_descr(row.get("description")))


def _override(uuid: str, row: dict, aliases: list[DnsHostAlias]) -> DnsOverride:
    return DnsOverride(
        uuid=uuid, enabled=_bool(row.get("enabled", "1")), hostname=_one(row.get("hostname")), domain=_one(row.get("domain")),
        rr=_one(row.get("rr")) or "A", server=_one(row.get("server")), mx=_one(row.get("mx")), mxprio=_int(row.get("mxprio")),
        ttl=_int(row.get("ttl")), txtdata=_descr(row.get("txtdata")), addptr=_bool(row.get("addptr")), description=_descr(row.get("description")),
        aliases=aliases)


def _forward(uuid: str, row: dict) -> DnsForward:
    # `type` is the selected option in settings/get and a plain value in the searches; a row without one is DNS over TLS (the model default).
    kind = _one(row.get("type")) or "dot"
    return DnsForward(
        uuid=uuid, kind="forward" if kind == "forward" else "dot", enabled=_bool(row.get("enabled", "1")), domain=_one(row.get("domain")),
        server=_one(row.get("server")), port=_int(row.get("port")), verify=_one(row.get("verify")),
        forward_tcp_upstream=_bool(row.get("forward_tcp_upstream")), forward_first=_bool(row.get("forward_first")),
        description=_descr(row.get("description")))


def _acl(uuid: str, row: dict) -> DnsAcl:
    return DnsAcl(uuid=uuid, enabled=_bool(row.get("enabled", "1")), name=_one(row.get("name")), action=_one(row.get("action")),
                  networks=_items(row.get("networks"))[:MAX_LIST_ITEMS], description=_descr(row.get("description")))


def _blocklist(uuid: str, row: dict) -> DnsBlocklist:
    # Counts only. The URLs of `lists` and the domains of the others are not copied.
    return DnsBlocklist(
        uuid=uuid, enabled=_bool(row.get("enabled", "1")), description=_descr(row.get("description")), types=_selected(row.get("type"))[:MAX_LIST_ITEMS],
        custom_lists=len(_items(row.get("lists"))), allowlist_count=len(_items(row.get("allowlists"))),
        blocklist_count=len(_items(row.get("blocklists"))), wildcard_count=len(_items(row.get("wildcards"))),
        source_nets=_items(row.get("source_nets"))[:MAX_LIST_ITEMS])


def _settings(model: dict) -> DnsSettings:
    general, advanced = model.get("general") or {}, model.get("advanced") or {}
    acls, forwarding = model.get("acls") or {}, model.get("forwarding") or {}
    private = _items(advanced.get("privateaddress"))
    return DnsSettings(
        enabled=_bool(general.get("enabled")), port=_int(general.get("port")), active_interfaces=_selected(general.get("active_interface")),
        dnssec=_bool(general.get("dnssec")), dns64=_bool(general.get("dns64")), regdhcp=_bool(general.get("regdhcp")),
        regdhcpstatic=_bool(general.get("regdhcpstatic")), regdhcpdomain=_one(general.get("regdhcpdomain")),
        hideidentity=_bool(advanced.get("hideidentity")), hideversion=_bool(advanced.get("hideversion")),
        prefetch=_bool(advanced.get("prefetch")), rebind_protection=bool(private), privateaddress_count=len(private),
        acl_default_action=_one(acls.get("default_action")), forwarding_system_nameservers=_bool(forwarding.get("enabled")),
        query_logging=_bool(advanced.get("logqueries")), outgoing_interfaces=_selected(general.get("outgoing_interface")))


def parse_settings(data: dict) -> HostDnsData:
    """The whitelisted inventory of an Unbound `settings/get` answer ({"unbound": {...}}); a field that is not read here is not kept."""
    model = data.get("unbound") if isinstance(data, dict) else None
    if not isinstance(model, dict):
        raise ValueError("no unbound model in the answer")
    truncated: list[str] = []
    by_host: dict[str, list[DnsHostAlias]] = {}
    for uuid, row in _cap(_rows(model.get("aliases"), "alias"), "aliases", truncated):
        for target in _selected(row.get("host")):   # the alias points at its override through the selected option of `host`
            by_host.setdefault(target, []).append(_alias(uuid, row))
    return HostDnsData(
        source="settings",
        overrides=[_override(uuid, row, by_host.get(uuid, [])) for uuid, row in _cap(_rows(model.get("hosts"), "host"), "overrides", truncated)],
        forwards=[_forward(uuid, row) for uuid, row in _cap(_rows(model.get("dots"), "dot"), "forwards", truncated)],
        acls=[_acl(uuid, row) for uuid, row in _cap(_rows(model.get("acls"), "acl"), "acls", truncated)],
        blocklists=[_blocklist(uuid, row) for uuid, row in _cap(_rows(model.get("dnsbl"), "blocklist"), "blocklists", truncated)],
        settings=_settings(model), truncated=truncated)


def parse_overrides_search(data: dict) -> list[DnsOverride]:
    """Host overrides of `searchHostOverride`: one row per override, its aliases as `_children` (rows with `isAlias`)."""
    out = []
    for row in (data.get("rows") or []) if isinstance(data, dict) else []:
        if not isinstance(row, dict) or row.get("isAlias") or not row.get("uuid"):
            continue
        children = [_alias(str(child["uuid"]), child) for child in row.get("_children") or [] if isinstance(child, dict) and child.get("uuid")]
        out.append(_override(str(row["uuid"]), row, children))
    return out


def parse_forward_search(data: dict) -> list[DnsForward]:
    return [_forward(str(row["uuid"]), row) for row in (data.get("rows") or []) if isinstance(row, dict) and row.get("uuid")] \
        if isinstance(data, dict) else []


def parse_dnsmasq(data: dict) -> DnsmasqDns:
    model = data.get("dnsmasq") if isinstance(data, dict) else None
    if not isinstance(model, dict):
        raise ValueError("no dnsmasq model in the answer")
    dhcp = model.get("dhcp") if isinstance(model.get("dhcp"), dict) else {}
    return DnsmasqDns(enabled=_bool(model.get("enable")), port=_int(model.get("port")), regdhcp=_bool(model.get("regdhcp")),
                      regdhcpstatic=_bool(model.get("regdhcpstatic")), interfaces=_selected(model.get("interface")),
                      no_dhcp_interfaces=_selected(dhcp.get("no_interface")))


# ── Reading a firewall ───────────────────────────────────────────────────────────────────────────────────────────

def _status(exc: Exception) -> int | None:
    return getattr(exc, "status", None)


class TooLarge(ValueError):
    """What would be stored for a firewall is bigger than MAX_JSON_BYTES."""


def _error_code(exc: Exception) -> str:
    if isinstance(exc, TooLarge):
        return "too_large"
    if isinstance(exc, OpnsenseForbiddenError):
        return "forbidden"
    if isinstance(exc, ValueError):
        return "invalid_answer"
    return "unreachable"


def _unavailable(*missing: str) -> list[str]:
    return [section for section in DNS_SECTIONS if section in missing]


async def _read_dnsmasq(host: OpnsenseHost, data: HostDnsData) -> None:
    """The DNS side of dnsmasq (who answers on port 53). Not being able to read it is no failure of the inventory."""
    try:
        data.dnsmasq = parse_dnsmasq(await client.dnsmasq_settings(host))
    except (OpnsenseAPIError, ValueError):
        data.unavailable = _unavailable("dnsmasq", *data.unavailable)


async def _fetch_by_search(host: OpnsenseHost) -> HostDnsData:
    """The single searches: overrides (with aliases), forwards and DNS over TLS. Everything else is `unavailable`."""
    data = HostDnsData(source="search_fallback", unavailable=_unavailable("acls", "blocklists", "settings"))
    data.overrides = _cap(parse_overrides_search(await client.search_dns_hosts(host)), "overrides", data.truncated)
    forwards: list[DnsForward] = []
    for call in (client.unbound_search_forward, client.unbound_search_dot):
        try:
            forwards += parse_forward_search(await call(host))
        except OpnsenseAPIError as exc:
            if _status(exc) not in (403, 404):
                raise
            data.unavailable = _unavailable("forwards", *data.unavailable)
    data.forwards = _cap(forwards, "forwards", data.truncated)
    return data


async def fetch(host: OpnsenseHost) -> HostDnsData:
    """Read one firewall. Raises OpnsenseAPIError (or ValueError for an answer that is not the model) when nothing could be read."""
    try:
        data = parse_settings(await client.unbound_settings(host))
    except OpnsenseAPIError as exc:
        if _status(exc) in (403, 404) or _BROKEN_FRAMING in str(exc):
            data = await _fetch_by_search(host)
        else:
            raise
    await _read_dnsmasq(host, data)
    return data


# ── Cache ────────────────────────────────────────────────────────────────────────────────────────────────────────

_locks: dict[str, asyncio.Lock] = {}
_attempts: dict[str, float] = {}   # time.monotonic() of the last read attempt of a host in this process (any outcome)


def _lock(host: OpnsenseHost) -> asyncio.Lock:
    return _locks.setdefault(str(host.id), asyncio.Lock())


def _from_row(host: OpnsenseHost, row: NetworkInventory | None) -> HostDns:
    if row is None:
        return HostDns(host_id=host.id, host_name=host.name)
    try:
        data = HostDnsData.model_validate(row.data or {})
    except ValueError:      # a cache written by another version: show nothing rather than guess
        data = HostDnsData()
    return HostDns(host_id=host.id, host_name=host.name, fetched_at=row.fetched_at, error=row.error, **data.model_dump())


async def _row(db: AsyncSession, host: OpnsenseHost) -> NetworkInventory | None:
    return await db.get(NetworkInventory, (host.id, AREA))


async def _read_and_store(db: AsyncSession, host: OpnsenseHost) -> NetworkInventory:
    row = await _row(db, host)
    _attempts[str(host.id)] = time.monotonic()
    try:
        data = await fetch(host)
        payload = data.model_dump(mode="json")
        if len(json.dumps(payload, separators=(",", ":"))) > MAX_JSON_BYTES:     # the row stays as it was; only the error is noted
            raise TooLarge("inventory too large")
    except (OpnsenseAPIError, ValueError) as exc:
        logger.info("DNS inventory of %s not read: %s", host.name, exc.__class__.__name__)
        if row is None:    # nothing cached yet: remember that the first read failed (fetched_at stays empty: never read)
            row = NetworkInventory(host_id=host.id, area=AREA, data={})
            db.add(row)
        row.error = _error_code(exc)
    else:
        if row is None:
            row = NetworkInventory(host_id=host.id, area=AREA)
            db.add(row)
        row.data, row.fetched_at, row.error = payload, datetime.now(timezone.utc), None
    try:
        await db.commit()
    except IntegrityError:   # the other backend of a pair stored its first read of this firewall at the same moment: take theirs
        await db.rollback()        # the rollback expires the host too: load it again before it is read (name, id)
        await db.refresh(host)
        row = await _row(db, host) or row
    return row


async def has_copy(db: AsyncSession, host: OpnsenseHost) -> bool:
    """Is there a stored copy (a read that worked or a first read that failed) of this firewall? No firewall is asked."""
    return await _row(db, host) is not None


async def get(db: AsyncSession, host: OpnsenseHost) -> HostDns:
    """The cached inventory; read live (and stored) once when there is none yet."""
    async with _lock(host):
        row = await _row(db, host)
        if row is None:
            row = await _read_and_store(db, host)
        return _from_row(host, row)


async def refresh_host(db: AsyncSession, host: OpnsenseHost, *, force: bool = False) -> HostDns:
    """Read the firewall again. Without `force` (the button) a read or an attempt of the last 60 seconds answers from the cache."""
    async with _lock(host):
        row = await _row(db, host)
        if not force:
            tried = _attempts.get(str(host.id))
            recent_read = (row is not None and row.error is None and row.fetched_at is not None
                           and datetime.now(timezone.utc) - row.fetched_at < timedelta(seconds=THROTTLE_SECONDS))
            recent_try = tried is not None and time.monotonic() - tried < THROTTLE_SECONDS
            if row is not None and (recent_read or recent_try):
                return _from_row(host, row)
        return _from_row(host, await _read_and_store(db, host))


async def refresh_all(db: AsyncSession) -> int:
    """The leader job: every enabled firewall, one after the other; an error is stored per host and never stops the loop.

    S-3: the ids and names are copied first and each firewall is loaded again just before it is read. A `db.rollback()` after an unexpected
    error expires every object of the session; touching one of the other hosts afterwards used to raise (MissingGreenlet) and end the run."""
    found = (await db.execute(select(OpnsenseHost.id, OpnsenseHost.name).where(OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name))).all()
    for host_id, name in [(row.id, row.name) for row in found]:
        try:
            host = await db.get(OpnsenseHost, host_id)
            if host is None or not host.enabled:       # removed or switched off while the job ran
                continue
            await refresh_host(db, host, force=True)
        except Exception:   # a bug in one firewall's answer must not stop the others
            logger.exception("DNS inventory of %s failed", name)
            await db.rollback()
    return len(found)


# ── Refresh after a change (S-7) ─────────────────────────────────────────────────────────────────────────────────

async def refresh_after_change(host_id: uuid_mod.UUID) -> None:
    """Read the firewall again after a DNS change was applied, so the DNS pages, the search and the consistency report show the change now and not
    up to 15 minutes later (S-7). Run as a background task after the answer of the change went out (own session: the one of the request is closed
    by then); ignores the 60-second throttle of the button; never raises, a failed read leaves the old copy for the 15-minute job."""
    try:
        async with SessionLocal() as db:
            host = await db.get(OpnsenseHost, host_id)
            if host is not None and host.enabled:
                await refresh_host(db, host, force=True)
    except Exception:
        logger.info("DNS inventory refresh after a change of %s failed", host_id)


# ── Fleet views (from the cache only: no firewall call) ──────────────────────────────────────────────────────────

async def _cached(db: AsyncSession) -> list[tuple[OpnsenseHost, NetworkInventory | None]]:
    hosts = (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name))).all()
    rows = {row.host_id: row for row in (await db.scalars(select(NetworkInventory).where(NetworkInventory.area == AREA))).all()}
    return [(host, rows.get(host.id)) for host in hosts]


def fleet_row(host: OpnsenseHost, row: NetworkInventory | None) -> DnsFleetRow:
    dns = _from_row(host, row)
    return DnsFleetRow(
        host_id=host.id, host_name=host.name, cluster_name=host.cluster_name, fetched_at=dns.fetched_at, error=dns.error,
        counts=DnsFleetCounts(
            overrides=len(dns.overrides), aliases=sum(len(o.aliases) for o in dns.overrides),
            forwards=sum(1 for f in dns.forwards if f.kind == "forward"), dot=sum(1 for f in dns.forwards if f.kind == "dot"),
            acls=len(dns.acls), blocklists=len(dns.blocklists)),
        unbound_enabled=dns.settings.enabled if dns.settings else None,
        acl_default_action=(dns.settings.acl_default_action or None) if dns.settings else None)


async def fleet(db: AsyncSession) -> list[DnsFleetRow]:
    return [fleet_row(host, row) for host, row in await _cached(db)]


def fqdn(hostname: str, domain: str) -> str:
    return ".".join(part for part in (hostname, domain) if part).lower()


class _Slim:
    """What the search needs of one firewall: its host overrides and one lower-case text per override (name, target, aliases, description).
    Built once per stored copy; it is out of date when `fetched_at` of the row is not the one it was built from."""
    __slots__ = ("fetched_at", "overrides", "haystacks")

    def __init__(self, fetched_at: datetime, overrides: list[DnsOverride]):
        self.fetched_at = fetched_at
        self.overrides = overrides
        self.haystacks = [_haystack(o) for o in overrides]


_slim: dict[uuid_mod.UUID, _Slim] = {}     # per firewall, in this process (Q7-06: the search parsed every inventory on every keystroke)


def _haystack(override: DnsOverride) -> str:
    texts = [fqdn(override.hostname, override.domain), override.server, override.description, override.txtdata,
             *(fqdn(alias.hostname, alias.domain) for alias in override.aliases)]
    return "\n".join(text.lower() for text in texts if text)


def _overrides_of(host: OpnsenseHost, row: NetworkInventory | None) -> _Slim | None:
    """The slim copy of a firewall's host overrides; None when it was never read. Rebuilt only when the stored copy changed."""
    if row is None or row.fetched_at is None:
        _slim.pop(host.id, None)
        return None
    known = _slim.get(host.id)
    if known is None or known.fetched_at != row.fetched_at:
        known = _slim[host.id] = _Slim(row.fetched_at, _from_row(host, row).overrides)
    return known


def _prune(entries: list[tuple[OpnsenseHost, NetworkInventory | None]]) -> None:
    """Drop the slim copies of firewalls that are gone or switched off (the cache holds at most one per enabled firewall)."""
    present = {host.id for host, _ in entries}
    for host_id in [key for key in _slim if key not in present]:
        del _slim[host_id]


async def cached_overrides(db: AsyncSession) -> list[tuple[OpnsenseHost, list[DnsOverride]]]:
    """The host overrides of every enabled firewall that has a cached inventory (the global search, WP-13); reads the database only."""
    entries = await _cached(db)
    _prune(entries)
    return [(host, slim.overrides if (slim := _overrides_of(host, row)) else []) for host, row in entries if row is not None]


async def cached_inventories(db: AsyncSession) -> list[tuple[OpnsenseHost, HostDns]]:
    """Every enabled firewall with its cached inventory (`fetched_at` empty = never read); reads the database only (the consistency report, WP-19)."""
    return [(host, _from_row(host, row)) for host, row in await _cached(db)]


def records(entries: Iterable[tuple[OpnsenseHost, NetworkInventory | None]], q: str = "") -> list[DnsRecordRow]:
    """Host overrides of all firewalls in the cache, sorted by name; `q` matches name, alias name, address and description (case blind)."""
    needle = q.strip().lower()
    out = []
    for host, row in entries:
        slim = _overrides_of(host, row)
        for override, haystack in zip(slim.overrides, slim.haystacks) if slim else ():
            if not needle or needle in haystack:
                out.append(DnsRecordRow(host_id=host.id, host_name=host.name, override=override))
    out.sort(key=lambda r: (fqdn(r.override.hostname, r.override.domain), r.host_name, r.override.rr, r.override.uuid))
    return out[:MAX_RECORDS]


async def fleet_records(db: AsyncSession, q: str = "") -> list[DnsRecordRow]:
    entries = await _cached(db)
    _prune(entries)
    return records(entries, q)
