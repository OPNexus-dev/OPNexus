"""Thin async client for the OPNsense REST API.

Endpoint paths verified against docs.opnsense.org and the OPNsense core
source (FilterController.php, Diagnostics/Api/InterfaceController.php,
Diagnostics/Api/FirewallController.php) — see README for the full table.
All of these are CORE endpoints; no os-firewall plugin exists or is
required.

Auth is HTTP Basic: username = API key, password = API secret.
"""
import asyncio
import copy
import ipaddress
import logging
from contextlib import contextmanager
from contextvars import ContextVar
import json
import re
import time
from typing import Any
from urllib.parse import quote

import httpx

from app import runtime_settings
from app.config import settings
from app.models.host import OpnsenseHost
from app.services import firewall_errors, firewall_url, fw_account_wire, opnsense_secret_store, overlay_service, tls_pin_service, write_lock
from app.services.redaction import MAX_ANSWER, redact_data, redact_text, scrub

logger = logging.getLogger(__name__)


class OpnsenseAPIError(Exception):
    pass


class OpnsenseAmbiguousError(OpnsenseAPIError):
    """The request may have been executed although no usable answer arrived (lost
    reply, timeout while waiting, server error, no UUID returned). A refusal the
    firewall actually answered is a plain OpnsenseAPIError; this one means the
    outcome of a write is unknown and must be reconciled, not retried blindly."""


class OpnsenseInUseError(OpnsenseAPIError):
    """The firewall refused to delete a category that rules still use (HTTP 500 "in use by"). A refusal, never an unknown outcome. The message is
    the German source sentence ("Kategorie wird noch von Regeln benutzt: a, b"), ``names`` the descriptions of the rules."""

    def __init__(self, message: str, names: list[str]):
        super().__init__(message)
        self.names = names


class OpnsenseNotFoundError(OpnsenseAPIError):
    """The firewall answered, but there is no such object (an empty `getRule` answer: unknown UUID, or a rule that is
    not part of the rules model - legacy or automatic). A refusal, never an unknown outcome."""


class GuardedChangeLockedError(OpnsenseAPIError):
    """Refused by OPNexus itself before anything was sent: a Guarded Change operation holds this firewall's write lock
    (services/guarded_change/gate.py). A refusal, never an unknown outcome."""
    status = 423


class OpnsenseForbiddenError(OpnsenseAPIError):
    """The firewall answered 403: the API key lacks the privilege for this endpoint. A refusal, not an unknown
    outcome; callers that only read can tell "no rights" from "unreachable". 401 (wrong key or secret) stays a
    plain OpnsenseAPIError."""


# (host id, secret) being tried out before it is stored (replacing a host's API key); only the calling task sees it.
_trial_secret: ContextVar[tuple[str, str] | None] = ContextVar("opnexus_trial_secret", default=None)


@contextmanager
def trying_secret(host: OpnsenseHost, secret: str):
    """Requests to this host inside the block authenticate with ``secret`` instead of the stored one; nothing is written."""
    token = _trial_secret.set((str(host.id), secret))
    try:
        yield
    finally:
        _trial_secret.reset(token)


def _secret_of(host: OpnsenseHost) -> str | None:
    trial = _trial_secret.get()
    if trial is not None and trial[0] == str(host.id):
        return trial[1]
    return opnsense_secret_store.read_secret(host.id)


def _client(host: OpnsenseHost) -> httpx.AsyncClient:
    # Before the secret is even read: an http:// host must never receive credentials.
    reason = firewall_url.check_base_url(host.base_url)
    if reason:
        raise OpnsenseAPIError(f"Host '{host.name}': {reason}")
    secret = _secret_of(host)
    if not secret:
        raise OpnsenseAPIError(f"Kein API-Secret für Host '{host.name}' hinterlegt")
    return httpx.AsyncClient(
        base_url=host.base_url.rstrip("/") + "/api",
        auth=(host.api_key, secret),
        verify=tls_pin_service.verify_argument(host.verify_tls, host.tls_ca_pem),
        timeout=runtime_settings.value("opnsense_timeout"),
        # Firewalls reached through the management overlay (WireGuard hub) go via the hub's CONNECT proxy.
        proxy=overlay_service.proxy_for(host.base_url),
    )


# ── Rule counters before a reload (B11) ────────────────────────────────────
# Every request below that makes OPNsense reload pf (filter/NAT apply; alias and IPsec reconfigure run
# `filter reload skip_alias` too, verified in core stable/26.7; OpenVPN/WireGuard/network may through interface
# registration) zeroes every rule counter. Whatever was hit since the last observation would be lost and a rule
# could later look "unused". So the counters are read right before, through rule_hit_service. A writer that has
# just sampled itself (the rule cleanup) switches this off for its own call with ``counters_already_sampled()``.
_sampled_already: ContextVar[bool] = ContextVar("opnexus_counters_sampled", default=False)


@contextmanager
def counters_already_sampled():
    token = _sampled_already.set(True)
    try:
        yield
    finally:
        _sampled_already.reset(token)


async def _before_reload(host: OpnsenseHost) -> None:
    if _sampled_already.get():
        return
    from app.services.rule_hit_service import sample_before_reload  # needs the database; this module does not
    try:
        await sample_before_reload(host)
    except Exception as exc:  # noqa: BLE001 - a failed sample must never block or fail the write itself
        logger.info("Counter probe before applying on %s failed: %s", host.name, exc)


async def _reload_gate(host: OpnsenseHost) -> None:
    """In front of every request that reloads pf: it loads whatever is stored, so not while a refused rule change is still in there."""
    from app.services.host_maintenance_service import ensure_reload_allowed  # needs the database; this module does not
    await ensure_reload_allowed(host)
    await _before_reload(host)


# ── Reads of one operation (1.48) ──────────────────────────────────────────
# The checks in front of a rollout ask a firewall for the same lists again and again (the alias list up to four times). Inside
# ``operation_reads()`` an identical GET to the same firewall is sent once, concurrent askers share it, and every write to that
# firewall forgets what was read from it. It lives only as long as one deploy operation: the next one reads fresh.
_reads: ContextVar[dict | None] = ContextVar("opnexus_operation_reads", default=None)
_ALIAS_LIST = "/firewall/alias/searchItem"


@contextmanager
def operation_reads(enabled: bool = True):
    """``enabled`` False switches sharing OFF for the block (and every task started in it). A block inside another one
    keeps the outer one's reads."""
    current = _reads.get()
    token = _reads.set((current if current is not None else {}) if enabled else None)
    try:
        yield
    finally:
        _reads.reset(token)


async def _shared_read(memo: dict, host: OpnsenseHost, path: str, kwargs: dict) -> Any:
    if path == _ALIAS_LIST and not kwargs.get("params"):
        kwargs = {**kwargs, "params": {"rowCount": -1}}  # one complete list for every asker
    key = (str(host.id), path, json.dumps(kwargs, sort_keys=True, default=str))
    return await _once(memo, key, lambda: _fetch(host, "GET", path, **kwargs))


async def _once(memo: dict, key: tuple, read) -> Any:
    task = memo.get(key)
    if task is None:
        task = memo[key] = asyncio.ensure_future(read())

        def forget_failure(done: asyncio.Future, key=key) -> None:
            if done.cancelled() or done.exception() is not None:
                if memo.get(key) is done:
                    del memo[key]  # a failed read is not an answer: the next asker tries again, as without sharing

        task.add_done_callback(forget_failure)
    return copy.deepcopy(await asyncio.shield(task))


def _forget_reads(host: OpnsenseHost) -> None:
    memo = _reads.get()
    if memo:
        for key in [k for k in memo if k[0] == str(host.id)]:
            del memo[key]


def _refuse_unresolved_placeholders(method: str, path: str, kwargs: dict) -> None:
    """Last line of defence for site variables: a payload that still contains a {{NAME}} placeholder was never
    resolved for this host and must not reach a firewall."""
    if method.upper() == "GET" or "json" not in kwargs:
        return
    from app.services.variables_service import PLACEHOLDER
    if PLACEHOLDER.search(json.dumps(kwargs["json"], default=str)):
        raise OpnsenseAPIError(f"{path}: Die Anfrage enthält eine nicht aufgelöste Variable ({{{{NAME}}}}) und wird nicht gesendet")


# ── When did OPNexus last write to a firewall? (R12) ─────────────────────────────────────────────────────────
# What the rule analysis and the management check read (rules, aliases, NAT, interfaces) is cached for a minute
# (rule_analysis/context.py). A write makes that picture wrong, so the cache asks here: a copy loaded before the last
# write of its firewall is not used. Recorded after the request, also when it failed or timed out (a lost reply may
# still have been executed). Reads that happen to be POST (alias lookup, diagnostics) are no writes.
_last_write: dict[str, float] = {}
_READ_ONLY_POSTS = ("/firewall/alias_util/findReferences", "/unbound/diagnostics/test_blocklist", "/ids/settings/searchInstalledRules")


def last_write(host: OpnsenseHost) -> float:
    """``time.monotonic()`` of the end of the last request that may have changed this firewall; 0.0 = none since start."""
    return _last_write.get(str(host.id), 0.0)


def _may_change(method: str, path: str) -> bool:
    return method.upper() not in ("GET", "HEAD", "OPTIONS") and path not in _READ_ONLY_POSTS and not path.startswith("/diagnostics/")


def _note_write(host: OpnsenseHost, method: str, path: str) -> None:
    if not _may_change(method, path):
        return
    _last_write[str(host.id)] = time.monotonic()
    _forget_reads(host)


async def _do_request(host: OpnsenseHost, method: str, path: str, **kwargs) -> httpx.Response:
    """The one way a request reaches a firewall (but the read-only probe ``observed_source_address``). Every write, whoever
    sends it (deploy coordinator or worker, bulk rollout, sweeper, maintenance), passes the Guarded Change write lock here."""
    _refuse_unresolved_placeholders(method, path, kwargs)
    from app.services.guarded_change import gate
    if not gate.needs_gate(method, path):
        return await _perform(host, method, path, **kwargs)
    # Guarded Change write lock: checked and held for the whole write (see gate.py); refused before sending.
    async with gate.write_slot(host.id) as holding:
        if holding is not None:
            raise GuardedChangeLockedError(gate.lock_message(path, host.name, holding))
        # Beta 1.5: an operation of ANOTHER OPNexus installation on this firewall (remote_lock.py)
        from app.services.guarded_change import remote_lock
        foreign = await remote_lock.foreign_operation(host)
        if foreign is not None:
            raise GuardedChangeLockedError(remote_lock.message(host.name, foreign))
        return await _perform(host, method, path, **kwargs)


async def _perform(host: OpnsenseHost, method: str, path: str, **kwargs) -> httpx.Response:
    """Send it, and keep the books every request that may change a firewall needs (``write_lock``, ``last_write``)."""
    changes = _may_change(method, path)
    if changes:
        await write_lock.record_write()         # before AND after: ``write_lock``, "Did anybody else write meanwhile?"
    try:
        return await _send(host, method, path, **kwargs)
    finally:
        _note_write(host, method, path)
        if changes:
            await write_lock.record_write()


def _failure_detail(exc: Exception, path: str, kwargs: dict) -> str:
    """The reason of a failed connection as a readable text: httpx gives an EMPTY text for a timeout, which left the message ending in a bare colon.
    A timeout names the call and the seconds waited; anything else without a text names the kind of error."""
    text = str(exc).strip()
    if text:
        return text
    if isinstance(exc, httpx.TimeoutException):
        limit = kwargs.get("timeout")
        if isinstance(limit, httpx.Timeout):
            seconds = limit.connect if isinstance(exc, httpx.ConnectTimeout) else limit.write if isinstance(exc, httpx.WriteTimeout) else limit.pool if isinstance(exc, httpx.PoolTimeout) else limit.read
        else:
            seconds = limit if isinstance(limit, (int, float)) else runtime_settings.value("opnsense_timeout")
        return f"Zeitüberschreitung: keine Antwort von {path} innerhalb von {float(seconds):g} s" if seconds else f"Zeitüberschreitung: keine Antwort von {path}"
    return type(exc).__name__


WEB_PAGE_ANSWER = "Die Firewall antwortete mit einer Webseite statt mit der API (etwa während eines Neustarts)"


async def _send(host: OpnsenseHost, method: str, path: str, **kwargs) -> httpx.Response:
    # ``known_secrets``: values THIS call sends (a new password, an OTP seed): taken out of the answer's text next to the key and the stored secret (1.47 B-2)
    known = tuple(s for s in (kwargs.pop("known_secrets", None) or ()) if s)
    async with _client(host) as client:
        try:
            resp = await client.request(method, path, **kwargs)
            resp.raise_for_status()
            return resp
        except httpx.HTTPStatusError as exc:
            # The body may reflect submitted secrets: keep only a scrubbed, bounded excerpt.
            secret = _secret_of(host)
            status = exc.response.status_code
            error = OpnsenseAmbiguousError if status >= 500 else OpnsenseForbiddenError if status == 403 else OpnsenseAPIError
            said = redact_text(exc.response.text, host.api_key, secret, *known)
            # A web page instead of an API answer (the web GUI while the firewall restarts): its markup says nothing to a person.
            if exc.response.text.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
                said = WEB_PAGE_ANSWER
            refusal = error(f"{exc.response.status_code} {path}: {said}")
            refusal.status = status
            # What the firewall said, parsed and scrubbed (None when it was no JSON object), and as one readable line (finding 2).
            refusal.body = _error_body(exc.response, *known)
            refusal.readable = firewall_errors.readable(refusal.body, host.api_key, secret, *known) if refusal.body else None
            raise refusal from exc
        except httpx.HTTPError as exc:
            if host.tls_ca_pem and "CERTIFICATE_VERIFY_FAILED" in str(exc):
                raise OpnsenseAPIError(
                    f"Das TLS-Zertifikat von {host.name} passt nicht zum festgesetzten Zertifikat "
                    "(Zertifikat erneuert oder Verbindung manipuliert?)"
                ) from exc
            if isinstance(exc, httpx.RemoteProtocolError):
                # The firewall answered, but the HTTP framing is broken (seen with
                # OPNsense 26.7: kernel TLS corrupts responses above ~64 KiB).
                raise OpnsenseAmbiguousError(
                    f"{host.name} hat eine beschädigte HTTP-Antwort geliefert ({exc}). "
                    "Bei OPNsense 26.x hilft meist `kern.ipc.tls.enable=0` (System ▸ Einstellungen ▸ "
                    "Tunables), siehe Handbuch „Fehlerbehebung“."
                ) from exc
            # Once the request was (partly) sent, a failed read/write says nothing about
            # whether the firewall executed it; a failed connect means it never did.
            error = OpnsenseAmbiguousError if isinstance(
                exc, (httpx.ReadTimeout, httpx.ReadError, httpx.WriteTimeout, httpx.WriteError)
            ) else OpnsenseAPIError
            raise error(f"Verbindung zu {host.name} fehlgeschlagen: {_failure_detail(exc, path, kwargs)}") from exc


def _redact_known(value: Any, known: tuple[str, ...]) -> Any:
    """The parsed structure with every value this call sent (a password, a seed) that the firewall echoes taken out of its strings (and keys): the structure is walked,
    no JSON text is rebuilt by replacing characters."""
    if isinstance(value, str):
        for secret in known:
            if secret and len(secret) >= 4:
                value = value.replace(secret, "[redacted]")
        return value
    if isinstance(value, dict):
        return {_redact_known(k, known): _redact_known(v, known) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_known(v, known) for v in value]
    return value


def _error_body(response: httpx.Response, *known_secrets: str) -> dict | None:
    if len(response.text) > MAX_ANSWER:       # not parsed at all: the message says only how long it was (redaction.unshown)
        return None
    try:
        parsed = response.json()
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None
    return _redact_known(scrub(parsed), known_secrets)


async def _request_readable(host: OpnsenseHost, method: str, path: str, **kwargs) -> Any:
    """Like ``_request``; a refusal whose answer says what is wrong carries that as one readable line instead of the raw (cut) body. For the
    objects that were built with finding 2 in mind (NPTv6, categories); the others keep their text."""
    try:
        return await _request(host, method, path, **kwargs)
    except OpnsenseAPIError as exc:
        text = getattr(exc, "readable", None)
        if not text or getattr(exc, "status", None) is None:
            raise
        better = type(exc)(f"{exc.status} {path}: {text}")
        better.status, better.body, better.readable = exc.status, exc.body, text
        raise better from exc


async def _request(host: OpnsenseHost, method: str, path: str, **kwargs) -> Any:
    memo = _reads.get()
    if memo is not None and method == "GET":
        return await _shared_read(memo, host, path, kwargs)
    return await _fetch(host, method, path, **kwargs)


async def _fetch(host: OpnsenseHost, method: str, path: str, **kwargs) -> Any:
    resp = await _do_request(host, method, path, **kwargs)
    if not resp.content:
        return None
    try:
        return resp.json()
    except (ValueError, RecursionError) as exc:
        raise OpnsenseAPIError(f"Ungültige API-Antwort von {host.name} bei {path}") from exc


async def _request_raw(host: OpnsenseHost, method: str, path: str, **kwargs) -> bytes:
    """Like _request(), but for endpoints that return a raw byte payload
    (e.g. backup/download's application/octet-stream) instead of JSON."""
    resp = await _do_request(host, method, path, **kwargs)
    return resp.content


# OPNsense checks the privilege (ACL) of an API user against the URL exactly as it was written, and its ACL patterns
# changed their spelling between releases: `getInterfaceStatistics`, `systemDisk`, `systemResources` and `systemTime`
# were camelCase up to 25.1 and are snake_case from 25.7 on (the other endpoints, e.g. `get_vip_status`, `system_swap`,
# `pf_statistics`, `rule_stats`, `pre_shared_keys`, have only ever had the snake_case ACL and are called that way).
# Both spellings reach
# the same action, so a user with "All pages" never notices; a restricted user gets a 403 for the wrong one
# (issue #8). The first spelling is the current one; the other is tried when the firewall refuses (403) or does not
# know (404) it, and the one that worked is remembered per firewall.
_acl_variant: dict[tuple[str, str], int] = {}


async def _request_acl(host: OpnsenseHost, method: str, paths: tuple[str, ...], *, remember_as: str | None = None,
                       **kwargs) -> Any:
    # remember_as: the key for the remembered spelling when the paths carry an id (one entry per action, not per object)
    key = (str(host.id), remember_as or paths[0])
    start = _acl_variant.get(key, 0)
    order = [(i, paths[i]) for i in list(range(start, len(paths))) + list(range(start))]
    errors: list[OpnsenseAPIError] = []
    for index, path in order:
        try:
            result = await _request(host, method, path, **kwargs)
        except OpnsenseAPIError as exc:
            if getattr(exc, "status", None) not in (403, 404):
                raise
            errors.append(exc)
            continue
        _acl_variant[key] = index
        return result
    # A refusal says more than "not found": the user lacks the right, whichever spelling the firewall knows.
    raise next((e for e in errors if isinstance(e, OpnsenseForbiddenError)), errors[0])


async def get_vip_status(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/diagnostics/interface/get_vip_status")


# ── Resource monitoring (read-only) ─────────────────────────────────────
# Diagnostics\Api\SystemController + InterfaceController, verified against
# core source (github.com/opnsense/core, master) AND live-verified with a
# real read-only GET against fw-primary (2026-09-17):
# https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/controllers/OPNsense/Diagnostics/Api/SystemController.php
# https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/controllers/OPNsense/Diagnostics/Api/InterfaceController.php
# Confirmed real shapes:
#   systemResources -> {"memory": {"total": "<bytes str>", "used": <bytes int>, ...}}
#   systemTime      -> {"uptime": "...", "loadavg": "0.28, 0.30, 0.26", ...}
#   systemDisk      -> {"devices": [{"mountpoint": "/", "used_pct": 2, ...}, ...]}
#   getInterfaceStatistics -> {"statistics": {"<label>": {"name": "igb0", "received-bytes": ..., "sent-bytes": ..., ...}, ...}}
async def get_system_resources(host: OpnsenseHost) -> dict:
    return await _request_acl(host, "GET", ("/diagnostics/system/system_resources", "/diagnostics/system/systemResources"))


async def get_system_time(host: OpnsenseHost) -> dict:
    return await _request_acl(host, "GET", ("/diagnostics/system/system_time", "/diagnostics/system/systemTime"))


async def get_system_disk(host: OpnsenseHost) -> dict:
    return await _request_acl(host, "GET", ("/diagnostics/system/system_disk", "/diagnostics/system/systemDisk"))


async def get_interface_statistics(host: OpnsenseHost) -> dict:
    return await _request_acl(host, "GET", ("/diagnostics/interface/get_interface_statistics", "/diagnostics/interface/getInterfaceStatistics"))


# Swap and CPU count, for the resource-threshold alert (1.24). Verified against core source
# (Diagnostics/Api/SystemController::systemSwapAction -> configd "system show swapinfo") and live
# (read-only GET, test-fw-3, OPNsense 26.7):
#   systemSwap  -> {"swap": [{"device": "/dev/da0p3", "total": "8388608", "used": "0"}]}   (KiB, strings;
#                  an empty list when the firewall has no swap)
#   cpu_usage/getCPUType -> ["QEMU Virtual CPU version 2.5+ (6 cores, 6 threads)"]
async def get_system_swap(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/diagnostics/system/system_swap")


async def get_cpu_type(host: OpnsenseHost) -> Any:
    return await _request(host, "GET", "/diagnostics/cpu_usage/getCPUType")


# Gateway health (read-only). Routes\Api\GatewayController::statusAction runs configd "interface gateways status"
# -> scripts/routes/gateway_status.php, which merges the configured gateways with dpinger's live numbers
# (src/etc/inc/plugins.inc.d/dpinger.inc, dpinger_status()). Live-verified on test-fw-3 (26.7):
#   {"items": [{"name": "WAN_GW", "address": "203.0.113.1", "status": "none", "loss": "~", "delay": "~",
#               "stddev": "~", "monitor": "~", "status_translated": "Online"}, ...], "status": "ok"}
# "status" is the machine-readable verdict: none (fine), down, force_down (switched off by the admin), delay,
# loss, delay+loss (thresholds of the gateway itself), anything else = pending. loss/delay/stddev are "12.3 %" /
# "4.5 ms" strings, or "~" while nothing is measured (e.g. monitoring disabled on that gateway). "status" is
# "failed" with no items when the firewall has no gateways. searchGateway carries the same numbers but with a
# translated status text ("Online"), so it is not used here.
async def get_gateway_status(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/routes/gateway/status")


async def toggle_carp_maintenance(host: OpnsenseHost) -> dict:
    """Toggle persistent CARP maintenance mode.

    Verified against OPNsense Core's InterfaceController::carpStatusAction
    and carp_set_status.php. Because the upstream action is a toggle, callers
    must bind it to freshly observed state and never retry an unclear result.
    """
    return _mutation_result(
        await _request(host, "POST", "/diagnostics/interface/carp_status/maintenance"),
        "CARP-Wartungsmodus umschalten", set(),
    )


async def search_rules(host: OpnsenseHost, *, all_rows: bool = False) -> dict:
    params = {"rowCount": -1} if all_rows else None
    return await _request(host, "GET", "/firewall/filter/searchRule", params=params)


async def search_aliases(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/firewall/alias/searchItem")


# Capacity of the pf tables and states (read-only, R19). Verified against core stable/26.7
# (Firewall/Api/AliasController::getTableSizeAction -> configd `filter diag table_size` -> pftablecount.py) and live on
# OPNsense 26.7.10 (2026-12-04, three firewalls):
#   get_table_size -> {"status": "ok", "size": 10000000, "used": 2998, "details": {"<table>": {"count": 1, "updated": null, ...}}}
#     size = limit of table entries over ALL tables together (0 = the skript could not read it), used = sum of the tables.
#   pf_states      -> {"current": "89", "limit": "814100"} (strings); {"result": "failed"} when pf gave no answer.
async def get_table_size(host: OpnsenseHost) -> dict:
    return await _request_acl(host, "GET", ("/firewall/alias/get_table_size", "/firewall/alias/getTableSize"))


# GeoIP database of a firewall (1.48, N1; live on 26.7): getGeoIP -> {"alias": {"geoip": {"url", "address_count", "file_count", "timestamp",
# ...}}}. ``url`` carries the licence key of the download account: it never leaves this function.
async def get_geoip(host: OpnsenseHost) -> dict | None:
    """``{"configured", "address_count", "file_count", "timestamp"}`` or None when the answer is not of that shape."""
    data = await _request(host, "GET", "/firewall/alias/getGeoIP")
    alias = data.get("alias") if isinstance(data, dict) else None
    geo = alias.get("geoip") if isinstance(alias, dict) else None
    if not isinstance(geo, dict):
        return None
    try:
        addresses, files = int(geo.get("address_count") or 0), int(geo.get("file_count") or 0)
    except (TypeError, ValueError):
        return None
    return {"configured": bool(str(geo.get("url") or "").strip()), "address_count": addresses, "file_count": files,
            "timestamp": str(geo.get("timestamp") or "")}


async def get_pf_states(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/diagnostics/firewall/pf_states")


async def search_all_aliases(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/firewall/alias/searchItem", params={"rowCount": -1})


async def add_alias_item(host: OpnsenseHost, payload: dict) -> dict:
    return _mutation_result(await _request(host, "POST", "/firewall/alias/addItem", json={"alias": payload}), "Alias anlegen", {"saved"})


async def set_alias_item(host: OpnsenseHost, alias_uuid: str, payload: dict) -> dict:
    return _mutation_result(await _request(host, "POST", f"/firewall/alias/setItem/{alias_uuid}", json={"alias": payload}), "Alias ändern", {"saved"})


async def del_alias_item(host: OpnsenseHost, alias_uuid: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/firewall/alias/delItem/{alias_uuid}"), "Alias entfernen", {"deleted", "not found"})


async def reconfigure_aliases(host: OpnsenseHost) -> dict:
    await _reload_gate(host)
    return _mutation_result(await _request(host, "POST", "/firewall/alias/reconfigure"), "Aliase anwenden", set())


async def get_rule_template(host: OpnsenseHost) -> dict:
    """`getRule` with no uuid (ApiMutableModelControllerBase's template
    response for a fresh, unsaved rule) — carries the exact `interface`
    selectOptionValues OPNsense's own rule-edit UI populates its dropdown
    from, including custom-named/opt/VLAN interfaces. Works even on a host
    with zero rules ever created, unlike deriving it from an existing
    rule's field metadata via plain `get`."""
    return await _request(host, "GET", "/firewall/filter/getRule")


def _mutation_result(data: Any, operation: str, results: set[str], *, secrets: tuple = ()) -> dict:
    # OPNsense's model API reports failures in JSON as well as HTTP errors.
    # See ApiMutableModelControllerBase::{add,set,del}Base and FilterBaseController::applyAction.
    if not isinstance(data, dict):
        raise OpnsenseAPIError(f"{operation}: Keine auswertbare Bestätigung der Firewall")
    result = str(data.get("result", "")).strip().lower()
    status = str(data.get("status", "")).strip().lower()
    accepted = result in results if "result" in data else status in {"ok", "done"}
    if data.get("validations") or not accepted or status in {"error", "failed"}:
        raise OpnsenseAPIError(f"{operation} von Firewall nicht bestätigt: {firewall_errors.readable(data, *secrets)}")
    return data


# -- Filter rules (FilterController -> ApiMutableModelControllerBase, rules.rule) --------------------------------
# Evidence for add/set/get/del/toggle/moveRuleBefore, checked 2026-10-22 against BOTH
#   source  opnsense/core tags 26.7.7, 26.1.9 and 25.7.11, src/opnsense/mvc/app/controllers/OPNsense/:
#           Firewall/Api/FilterController.php (the *RuleAction methods, moveRuleBeforeAction, ittrRules),
#           Firewall/Api/FilterBaseController.php (applyAction),
#           Base/ApiMutableModelControllerBase.php (addBase, setBase, getBase, delBase, toggleBase)
#   live    OPNsense 26.7.7 on two lab test firewalls (scratch rules whose description began with
#           `opnexus-b4-probe`, deleted again and applied afterwards; nothing was left behind).
# Same in all three source lines unless said otherwise; the live checks cover 26.7.7 only.
#
# addRule      POST, body {"rule": {...}}. Answer {"result": "saved", "uuid": "<new>"}; a validation failure is HTTP 200
#              {"result": "failed", "validations": {"rule.<field>": "<text>"}} (so _mutation_result raises).
#              `sequence` is a FilterSequenceField (models/OPNsense/Firewall/Filter.xml: 1..999999, default 1;
#              `sort_order` and `prio_group` are volatile, derived). Live: without `sequence` the rule gets the
#              highest sequence of ALL rules + 100 (566, 666, 766, ...), so a copy always lands at the END of its
#              prio_group; an explicit `sequence` IS honoured (sequence "3" -> sort_order 400000.0000003) and is not
#              checked for uniqueness. A restore can therefore either send the old number or call moveRuleBefore.
# setRule      POST /{uuid}, body {"rule": {...}}; answer {"result": "saved"}. It is an upsert (a well-formed unknown
#              UUID creates the rule) - never call it for a rule that may be gone.
# delRule      POST /{uuid}. {"result": "deleted"} or {"result": "not found"} (unknown, legacy and automatic UUIDs all
#              answer "not found", HTTP 200, nothing changes). 26.1 and 26.7 accept a comma-separated list; 25.7 a
#              single UUID. Consequence: "not found" proves nothing about a rule being gone - re-read it.
# getRule      GET /{uuid} -> {"rule": {...}} (every field of the rules model, select fields as
#              {"<option>": {"value": "<label>", "selected": 0|1}}, `categories` a select dict - or [] when the rule has
#              none -; no `uuid` key; read-only: `sequence`, `sort_order`, `prio_group` and the nested `audit`).
#              Live: an unknown, legacy (hex label) or automatic UUID answers HTTP 200 with a bare `[]`. 25.7 and 26.1
#              also know `?fetchmode=copy` (pre-fills `sequence`); 26.7.7 no longer has it - not used here.
#              Without a UUID it returns the template of a new rule (see get_rule_template above).
# toggleRule   POST /{uuid}/{enabled} - `enabled` is "0" or "1" and EXPLICIT; without it the rule flips (never do that).
#              Answer {"result": "Enabled"|"Disabled", "changed": true|false}. The explicit form is idempotent: repeating
#              it answers the same result with "changed": false (live: 0,0 -> true,false; 1,1 -> true,false). Any other
#              value answers {"result": "failed", "changed": false}; an unknown or legacy UUID, a GET, or a model that
#              has no such node answers {"result": "failed"} without "changed" - all HTTP 200. It only edits the
#              configuration; nothing reaches pf before apply() (the rule keeps its sort_order, searchRule shows
#              enabled "0"/"1" at once). 26.1/26.7 take a list of UUIDs (explicit value only); 25.7 one UUID.
# moveRuleBefore  POST /{selected}/{target}. {"status": "ok"} (no "result" key). Both rules must be in the same
#              `prio_group` - the sort_order prefix - which is NOT the interface: every single-interface rule of every
#              interface shares 400000 (lan and wan rules can be moved before each other), floating rules (several or
#              no interface) are 200000, interface-group rules 3000xx. Live: unknown UUID, same UUID twice and
#              different groups all answer HTTP 500 {"errorMessage": "Unexpected error, check log for details",
#              "errorTitle": "Filter"}, a GET answers 200 {"status": "error"}. A 500 is Ambiguous in _do_request, so a
#              caller that wants to tell "refused" from "unknown" must read sort_order back. The move only touches
#              `sequence` of the moved rule (and, when the gap is too small, of the rules behind the target); legacy
#              rules are not in the model and cannot be an anchor.
# apply        POST. {"status": "OK\n\n"} after `filter reload skip_alias`. FilterBaseController has no savepoint here.
# Keys of a rule payload that only OPNexus uses (where the rule is placed); never sent to the firewall.
OPNEXUS_ONLY_RULE_KEYS = frozenset({"placement"})


def _wire_rule(payload: dict) -> dict:
    return {k: v for k, v in payload.items() if k not in OPNEXUS_ONLY_RULE_KEYS}


async def add_rule(host: OpnsenseHost, payload: dict) -> dict:
    return _mutation_result(await _request(host, "POST", "/firewall/filter/addRule", json={"rule": _wire_rule(payload)}), "Regel anlegen", {"saved"})


async def set_rule(host: OpnsenseHost, rule_uuid: str, payload: dict) -> dict:
    return _mutation_result(await _request(host, "POST", f"/firewall/filter/setRule/{rule_uuid}", json={"rule": _wire_rule(payload)}), "Regel ändern", {"saved"})


async def del_rule(host: OpnsenseHost, rule_uuid: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/firewall/filter/delRule/{rule_uuid}"), "Regel entfernen", {"deleted", "not found"})


_RULE_REF = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")


def _rule_ref(rule_uuid: str) -> str:
    """A rule reference ends up in the URL path: refuse anything that could leave it."""
    if not isinstance(rule_uuid, str) or not _RULE_REF.match(rule_uuid):
        raise OpnsenseAPIError("Ungültige Regel-UUID")
    return rule_uuid


async def get_rule(host: OpnsenseHost, rule_uuid: str) -> dict:
    """The full model record of one rule (`getRule/{uuid}`, the inner `rule` dict, select fields still in
    OPNsense's option form - reduce them with rule_write_payload()). A rule that is not in the rules model (unknown,
    legacy hex label, automatic) is answered with `[]`: raises OpnsenseNotFoundError."""
    data = await _request(host, "GET", f"/firewall/filter/getRule/{_rule_ref(rule_uuid)}")
    rule = data.get("rule") if isinstance(data, dict) else None
    if isinstance(rule, dict) and rule:
        return rule
    if data == [] or data == {}:
        raise OpnsenseNotFoundError(f"Regel {rule_uuid} gibt es auf {host.name} nicht (oder sie ist keine bearbeitbare Regel)")
    raise OpnsenseAPIError(f"Regel lesen: Keine auswertbare Antwort von {host.name}")


async def toggle_rule(host: OpnsenseHost, rule_uuid: str, enabled: bool) -> dict:
    """Sets the rule's `enabled` flag to exactly `enabled` (`toggleRule/{uuid}/1|0`; never the flipping form) and
    returns OPNsense's answer, e.g. {"result": "Disabled", "changed": False}. Repeating it is harmless. Only the
    configuration changes; call apply() afterwards. A refusal (unknown or legacy UUID) is a plain OpnsenseAPIError,
    a lost answer an OpnsenseAmbiguousError - then read the rule back before doing anything else."""
    if not isinstance(enabled, bool):
        raise TypeError("toggle_rule: 'enabled' must be a bool (an implicit flip would not be idempotent)")
    data = await _request(host, "POST", f"/firewall/filter/toggleRule/{_rule_ref(rule_uuid)}/{1 if enabled else 0}")
    return _mutation_result(data, "Regel ein-/ausschalten", {"enabled" if enabled else "disabled"})


# Fields of a getRule record that a write must not send: the UUID is the rule's identity, `sequence` is assigned
# on creation (sort_order and prio_group are derived from it), `audit` is metadata OPNsense maintains itself.
RULE_READONLY_FIELDS = frozenset({"uuid", "sequence", "sort_order", "prio_group", "audit"})


def rule_write_payload(rule: dict) -> dict[str, str]:
    """Turns a getRule record into the flat form addRule/setRule accept: select fields become their selected
    option(s), comma-separated (`lan,wan`; none selected -> ""), the empty-list form of an empty multi-select
    becomes "", read-only fields are left out. Live round trip on 26.7.7 (getRule -> this -> addRule -> getRule)
    gave an identical record except uuid/sequence/sort_order/audit for single-interface, multi-interface (floating),
    no-interface (floating), interface-group, ICMP and any-protocol rules with categories, aliases, port ranges,
    TCP flags, tags and state limits."""
    out: dict[str, str] = {}
    for key, value in rule.items():
        if key in RULE_READONLY_FIELDS:
            continue
        if isinstance(value, dict):
            if value and all(isinstance(o, dict) and "selected" in o for o in value.values()):
                out[key] = ",".join(k for k, o in value.items() if o.get("selected") and k != "")
            # any other nested dict is metadata and is not sent
        elif isinstance(value, list):
            out[key] = ",".join(str(v) for v in value)
        else:
            out[key] = "" if value is None else str(value)
    return out


async def apply(host: OpnsenseHost) -> dict:
    await _reload_gate(host)
    return _mutation_result(await _request(host, "POST", "/firewall/filter/apply"), "Änderungen anwenden", set())


async def get_hasync(host: OpnsenseHost) -> dict:
    """System > High Availability settings, read-only: `core/hasync/get` (Core/Api/HasyncController extends
    ApiMutableModelControllerBase, model Core/Hasync.xml; identical in opnsense/core 25.7.11, 26.1.9 and 26.7.7).
    Answer {"hasync": {"pfsyncinterface": {"": {"value": "Disabled", ...}, "lan": {"value": "LAN", "selected": 1},
    ...}, "pfsyncpeerip": "<address or empty>", "synchronizetoip": ..., "syncitems": {...}}} - `pfsyncinterface` is an
    InterfaceField (the selected option, "" = disabled), `pfsyncpeerip` a NetworkField without mask. Live on 26.7.7
    (both nodes of the lab cluster): pfsyncinterface `lan`, a peer address, synchronizetoip empty. Used by the rule
    cleanup to keep pfsync rules out of reach (rule_analysis/protection.py); it reads nothing secret (the sync
    password field comes back, but is never stored or logged by the caller)."""
    return await _request(host, "GET", "/core/hasync/get")


# ── HA config sync trigger (1.45 K3) ─────────────────────────────────────────────────────────────────────────────────────
# Core/Api/HasyncStatusController (opnsense/core 26.7.10), measured live in LIVE-K0.md (2026-12-14):
#   GET  core/hasync_status/services          the services of the PARTNER (xmlrpc), {"total", "rowCount", "current", "rows": [{name, description, status, uid, ...}]};
#                                             `kea-dhcp` only once Kea is switched on on the partner
#   POST core/hasync_status/restart/{service} runs the config sync first (every ticked item), then restarts only `service` on the partner:
#                                             {"response": "Service `kea-dhcp[v4]' has been restarted.", "status": "ok"} or {"status": "error", "message": ...};
#                                             it takes 9.5 to 10 s (the default read timeout of 10 s ended as "ambiguous" although the sync had run)
# Rights: page-status-habackup on the source (it can restart ANY service of the partner), page-xmlrpclibrary on the partner.
HASYNC_RESTART_TIMEOUT = 60.0
HASYNC_RESTARTABLE = frozenset({"kea-dhcp", "ntpd", "dhcrelay", "unbound", "dnsmasq"})       # the services of the Kea, relay, Unbound and Dnsmasq syncs and the carrier (ha_sync_restart_service): never a name from a client


async def hasync_services(host: OpnsenseHost) -> dict:
    """`core/hasync_status/services` (read-only): the partner's service list."""
    return await _request(host, "GET", "/core/hasync_status/services")


_SERVICE_ID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


async def hasync_restart_service(host: OpnsenseHost, service: str, service_id: str | None = None) -> dict:
    """`POST core/hasync_status/restart/{service}[/{service_id}]` on the sync SOURCE: syncs the whole configuration and restarts ``service`` on the partner. Only the
    names in ``HASYNC_RESTARTABLE`` are sent. ``service_id`` (1.46 V3a: the uuid of one DHCP relay, `HasyncStatusController::restartAction($service, $service_id)`; the
    partner's `dhcrelay_services` names each relay by its uuid) must be a uuid; anything else is refused here. A timeout or a 5xx raises ``OpnsenseAmbiguousError`` (the sync
    may have run: the caller checks, it does not repeat)."""
    if service not in HASYNC_RESTARTABLE:
        raise OpnsenseAPIError(f"Dienst {service} wird nicht über die Synchronisation neu gestartet")
    if service_id is not None and not _SERVICE_ID.fullmatch(service_id):
        raise OpnsenseAPIError("Dienst-ID wird nicht über die Synchronisation neu gestartet")
    timeout = httpx.Timeout(runtime_settings.value("opnsense_timeout"), read=HASYNC_RESTART_TIMEOUT)
    data = await _request(host, "POST", f"/core/hasync_status/restart/{service}" + (f"/{service_id}" if service_id else ""), timeout=timeout)
    return _mutation_result(data, "Konfigurationsabgleich", set())


async def move_rule_before(host: OpnsenseHost, selected_uuid: str, target_uuid: str) -> dict:
    """`firewall/filter/moveRuleBefore/{selected_uuid}/{target_uuid}`
    (FilterController::moveRuleBeforeAction) — repositions `selected_uuid`
    to sit directly before `target_uuid` via gap-numbered `sequence`
    floats, scoped to rules sharing the same `prio_group` (the sort_order
    prefix, see the evidence block above - not the interface). Verified against OPNsense core source and live
    (26.7.7): no "move to top/bottom"
    sentinel exists, and both UUIDs must resolve to existing rules in the
    SAME prio_group or the controller throws (HTTP 500, which this client
    reports as OpnsenseAmbiguousError). On success it returns
    `{"status": "ok"}` (confirmed against FilterController.php directly —
    unlike addRule/setRule/delRule this has no "result" key at all), so
    this is dispatched through _mutation_result with an empty `results`
    set exactly like apply()/reconfigure_aliases() above, which fall back
    to the status-based branch rather than the result-based one."""
    return _mutation_result(
        await _request(host, "POST", f"/firewall/filter/moveRuleBefore/{selected_uuid}/{target_uuid}"),
        "Regel verschieben", set(),
    )


async def get_log(host: OpnsenseHost, limit: int = 200, digest: str | None = None) -> Any:
    """`digest` (verified against OPNsense core's scripts/filter/read_log.py)
    is an MD5 hash of the last-seen log line: when set, OPNsense returns
    only lines strictly newer than it, reading in reverse-chronological
    order and stopping at the matching digest. Each returned record's own
    `__digest__` field is the next cursor — see log_ingest_service.py for
    the incremental-polling consumer. Omitted (None/empty) preserves the
    prior plain "latest N lines" behaviour."""
    params: dict[str, Any] = {"limit": limit}
    if digest:
        params["digest"] = digest
    return await _request(host, "GET", "/diagnostics/firewall/log", params=params)


# `info` asks the package mirror: on a firewall that cannot reach it the answer takes minutes (live: 30 s, 120 s; on a firewall without DNS 206 s, measured in the
# second 1.47 live round: configd gives up on the mirror after 120 s, twice). The plugin jobs (B-4) wait for it on purpose, because it is their proof; everything
# else keeps the normal time limit.
INFO_READ_TIMEOUT = 300.0


async def get_firmware_info(host: OpnsenseHost, *, read_timeout: float | None = None) -> dict:
    """`core/firmware/info` (FirmwareController::infoAction) — deliberately
    not `core/firmware/status`, which triggers a slow network update-check.
    Response includes a `package` array with hundreds of entries; callers
    should only use product_id/product_version from it. ``read_timeout``: wait this long for the answer (the plugin jobs: ``INFO_READ_TIMEOUT``)."""
    if read_timeout is None:
        return await _request(host, "GET", "/core/firmware/info")
    return await _request(host, "GET", "/core/firmware/info", timeout=httpx.Timeout(runtime_settings.value("opnsense_timeout"), read=read_timeout))


async def search_certificates(host: OpnsenseHost) -> dict:
    """`trust/cert/search` (Trust\\Api\\CertController::searchAction) — lists
    end-entity certificates only. CAs live in the separate `trust/ca/search`
    endpoint (CaController), see search_ca() below."""
    return await _request(host, "GET", "/trust/cert/search")


async def search_ca(host: OpnsenseHost) -> dict:
    """`trust/ca/search` (Trust\\Api\\CaController::searchAction ->
    searchBase('ca'), same ApiMutableModelControllerBase pattern as
    search_certificates() above — verified directly against
    CaController.php and Trust/Ca.xml on github.com/opnsense/core master,
    2026-09-09). The Ca.xml model declares commonname/valid_from/valid_to
    same as the cert model, so the response is parsed the same way — see
    live_certificates_service.get_live_cas()."""
    return await _request(host, "GET", "/trust/ca/search")


async def search_port_forward_rules(host: OpnsenseHost) -> dict:
    """`firewall/d_nat/searchRule` (Firewall\\Api\\DNatController::
    searchRuleAction). Controller-name-derived path: DNatController -> d_nat,
    same snake-casing convention as the other controllers here. The rows
    also include synthetic OPNsense-automatic entries (uuid like
    "automatic_wan_1", is_automatic true) that addRule/setRule/delRule
    cannot target — callers must filter those out before treating a row as
    editable/adoptable."""
    return await _request(host, "GET", "/firewall/d_nat/searchRule", params={"rowCount": -1})


async def add_port_forward_rule(host: OpnsenseHost, payload: dict) -> dict:
    return _mutation_result(await _request(host, "POST", "/firewall/d_nat/addRule", json={"rule": payload}), "Port-Forward-Regel anlegen", {"saved"})


async def set_port_forward_rule(host: OpnsenseHost, rule_uuid: str, payload: dict) -> dict:
    return _mutation_result(await _request(host, "POST", f"/firewall/d_nat/setRule/{rule_uuid}", json={"rule": payload}), "Port-Forward-Regel ändern", {"saved"})


async def del_port_forward_rule(host: OpnsenseHost, rule_uuid: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/firewall/d_nat/delRule/{rule_uuid}"), "Port-Forward-Regel entfernen", {"deleted", "not found"})


async def apply_port_forward(host: OpnsenseHost) -> dict:
    """`firewall/d_nat/apply` — inherited from FilterBaseController, runs the
    exact same `configdRun('filter reload skip_alias')` as /firewall/filter/
    apply (verified in core source: neither DNatController nor
    FilterController override applyAction). Called via its own semantically
    named endpoint anyway, matching what OPNsense's own UI does."""
    await _reload_gate(host)
    return _mutation_result(await _request(host, "POST", "/firewall/d_nat/apply"), "Änderungen anwenden", set())


async def list_backups(host: OpnsenseHost) -> dict:
    """`core/backup/backups/this` (Core\\Api\\BackupController::backupsAction)
    — "this" is the literal provider key for the local host itself, not the
    OPNexus host id. Lists OPNsense's own auto-created revisions under
    /conf/backup (every config save creates one — there is no API action to
    force a fresh one on demand), newest first."""
    return await _request(host, "GET", "/core/backup/backups/this")


async def download_backup(host: OpnsenseHost, backup_id: str | None = None) -> bytes:
    """`core/backup/download/this[/{backup}]` (BackupController::downloadAction)
    — raw config.xml bytes (application/octet-stream), not JSON. Omitting
    backup_id downloads the newest revision."""
    path = "/core/backup/download/this" + (f"/{backup_id}" if backup_id else "")
    return await _request_raw(host, "GET", path)


async def search_one_to_one_rules(host: OpnsenseHost) -> dict:
    """Read-only OneToOneController search of Filter.onetoone.rule."""
    return await _request(host, "GET", "/firewall/one_to_one/searchRule", params={"rowCount": -1})


async def add_one_to_one_rule(host: OpnsenseHost, payload: dict) -> dict:
    return _mutation_result(await _request(host, "POST", "/firewall/one_to_one/addRule", json={"rule": payload}), "1:1 NAT-Regel anlegen", {"saved"})


async def set_one_to_one_rule(host: OpnsenseHost, rule_uuid: str, payload: dict) -> dict:
    return _mutation_result(await _request(host, "POST", f"/firewall/one_to_one/setRule/{rule_uuid}", json={"rule": payload}), "1:1 NAT-Regel ändern", {"saved"})


async def del_one_to_one_rule(host: OpnsenseHost, rule_uuid: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/firewall/one_to_one/delRule/{rule_uuid}"), "1:1 NAT-Regel entfernen", {"deleted", "not found"})


async def apply_one_to_one(host: OpnsenseHost) -> dict:
    """Apply through the type-specific controller, using FilterBaseController reload."""
    await _reload_gate(host)
    return _mutation_result(await _request(host, "POST", "/firewall/one_to_one/apply"), "Änderungen anwenden", set())


# ── NPTv6 (1.47 B-6) ─────────────────────────────────────────────────────────────────────────────────────────────────────────
# NptController (opnsense/core 24.1 to master, read for the S0 result of docs/PLAN-1.47-DESIGN-B6.md), model Filter.xml npt.rule; right
# page-firewall-nat-npt. camelCase paths as with 1:1 NAT. Before 24.1 there is no controller (404). Do NOT use GET firewall/npt/get: that is the
# whole filter model.

def _rule_uuid_path(rule_uuid: str) -> str:
    return _rule_ref(rule_uuid)


async def search_npt_rules(host: OpnsenseHost) -> dict:
    """Read-only NptController::searchRuleAction. Up to 25.7 the answer holds only enabled, sequence, source_net, destination_net, trackif and
    description (no interface, no log): npt_service.list_rules completes such rows."""
    return await _request(host, "GET", "/firewall/npt/searchRule", params={"rowCount": -1})


async def get_npt_rule(host: OpnsenseHost, rule_uuid: str) -> dict:
    """The full model record of one NPTv6 rule (`getRule/{uuid}`, the inner `rule` dict in OPNsense's option form); an unknown UUID
    answers `[]` and raises OpnsenseNotFoundError."""
    data = await _request(host, "GET", f"/firewall/npt/getRule/{_rule_uuid_path(rule_uuid)}")
    rule = data.get("rule") if isinstance(data, dict) else None
    if isinstance(rule, dict) and rule:
        return rule
    if data == [] or data == {}:
        raise OpnsenseNotFoundError(f"NPTv6-Regel {rule_uuid} gibt es auf {host.name} nicht")
    raise OpnsenseAPIError(f"NPTv6-Regel lesen: Keine auswertbare Antwort von {host.name}")


async def add_npt_rule(host: OpnsenseHost, payload: dict) -> dict:
    return _mutation_result(await _request_readable(host, "POST", "/firewall/npt/addRule", json={"rule": payload}), "NPTv6-Regel anlegen", {"saved"})


async def set_npt_rule(host: OpnsenseHost, rule_uuid: str, payload: dict) -> dict:
    return _mutation_result(await _request_readable(host, "POST", f"/firewall/npt/setRule/{_rule_uuid_path(rule_uuid)}", json={"rule": payload}), "NPTv6-Regel ändern", {"saved"})


async def del_npt_rule(host: OpnsenseHost, rule_uuid: str) -> dict:
    return _mutation_result(await _request_readable(host, "POST", f"/firewall/npt/delRule/{_rule_uuid_path(rule_uuid)}"), "NPTv6-Regel entfernen", {"deleted", "not found"})


async def apply_npt(host: OpnsenseHost) -> dict:
    """`firewall/npt/apply` (FilterBaseController::applyAction: `filter reload`, which resets the rule counters: sample them first)."""
    await _reload_gate(host)
    return _mutation_result(await _request_readable(host, "POST", "/firewall/npt/apply"), "Änderungen anwenden", set())


# ── Categories (1.47 B-1a) ───────────────────────────────────────────────────────────────────────────────────────────────────
# CategoryController (opnsense/core 23.7 to master, read for P2 of docs/PLAN-1.47-DESIGN-B1.md), model Category.xml (name, color, auto); right
# page-firewall-categories for everything. The read pattern of the rights "Firewall: Rules" and "Destination NAT" knows only `search_item*`, so the list
# is asked in snake_case first (what a user with only those rights may call) and in camelCase second. No apply: a category is only configuration.

async def search_categories(host: OpnsenseHost) -> dict:
    """Read-only CategoryController::searchItemAction: rows with uuid, name, color, auto (and a count of its uses)."""
    return await _request_acl(host, "GET", ("/firewall/category/search_item", "/firewall/category/searchItem"), params={"rowCount": -1})


async def add_category(host: OpnsenseHost, payload: dict) -> dict:
    return _mutation_result(await _request_readable(host, "POST", "/firewall/category/addItem", json={"category": payload}), "Kategorie anlegen", {"saved"})


async def set_category(host: OpnsenseHost, category_uuid: str, payload: dict) -> dict:
    return _mutation_result(await _request_readable(host, "POST", f"/firewall/category/setItem/{_rule_ref(category_uuid)}", json={"category": payload}), "Kategorie ändern", {"saved"})


async def del_category(host: OpnsenseHost, category_uuid: str) -> dict:
    """The firewall refuses to delete a category a rule still uses. Live (26.7.10): HTTP 500 {"errorTitle": "Item categories.category {x} in use by:",
    "errorMessage": "Filter - <rule description> edited {Filter.rules.rule.<uuid>}\\n"}. That is raised as OpnsenseInUseError with the sentence."""
    try:
        data = await _request_readable(host, "POST", f"/firewall/category/delItem/{_rule_ref(category_uuid)}")
    except OpnsenseAPIError as exc:
        names = firewall_errors.in_use_rule_names(getattr(exc, "body", None))
        if names is not None:
            raise OpnsenseInUseError(firewall_errors.in_use_sentence(names), names) from exc
        raise
    return _mutation_result(data, "Kategorie entfernen", {"deleted", "not found"})


async def search_outbound_nat_rules(host: OpnsenseHost) -> dict:
    """Read-only SourceNatController search; synthetic automatic rows are separated by the caller."""
    return await _request(host, "GET", "/firewall/source_nat/searchRule", params={"rowCount": -1})


async def add_outbound_nat_rule(host: OpnsenseHost, payload: dict) -> dict:
    return _mutation_result(await _request(host, "POST", "/firewall/source_nat/addRule", json={"rule": payload}), "Outbound NAT-Regel anlegen", {"saved"})


async def set_outbound_nat_rule(host: OpnsenseHost, rule_uuid: str, payload: dict) -> dict:
    return _mutation_result(await _request(host, "POST", f"/firewall/source_nat/setRule/{rule_uuid}", json={"rule": payload}), "Outbound NAT-Regel ändern", {"saved"})


async def del_outbound_nat_rule(host: OpnsenseHost, rule_uuid: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/firewall/source_nat/delRule/{rule_uuid}"), "Outbound NAT-Regel entfernen", {"deleted", "not found"})


async def apply_outbound_nat(host: OpnsenseHost) -> dict:
    """Apply through the type-specific controller, using FilterBaseController reload."""
    await _reload_gate(host)
    return _mutation_result(await _request(host, "POST", "/firewall/source_nat/apply"), "Änderungen anwenden", set())


async def get_source_nat_settings(host: OpnsenseHost) -> dict:
    """Read only. SourceNatController::getAction; shape differs by release."""
    return await _request(host, "GET", "/firewall/source_nat/get")


# Core controllers, checked against OPNsense core source:
# https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/controllers/OPNsense/Core/Api/FirmwareController.php
# https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/controllers/OPNsense/Core/Api/SystemController.php
async def get_pf_rule_statistics(host: OpnsenseHost) -> dict:
    """`diagnostics/firewall/pfStatistics/rules` (Diagnostics Api FirewallController):
    {"rules": {"filter rules": {"@N <pf rule text> label \"<uuid>\"": {evaluations, packets,
    bytes, states, ...}}}}. Verified live on OPNsense 26.7: the pf label of a rule created in
    the rule editor/API is its UUID, so counters can be tied to rules; automatic rules carry
    an md5 label instead."""
    return await _request(host, "GET", "/diagnostics/firewall/pf_statistics/rules")


# ── Rule analysis (read-only) ─────────────────────────────────────────────
# Checked against opnsense/core master (2026-10-21) and live on OPNsense 26.7:
# - Firewall/Api/FilterUtilController::ruleStatsAction runs configd `!filter rule stats` and
#   returns {"status": "ok", "stats": {"<label>": {pf_rules, evaluations, packets, bytes, states}}};
#   the label is the rule UUID (MVC), an md5 (automatic) or a 32-hex label (unmigrated legacy).
# - Firewall/Api/AliasUtilController::findReferencesAction requires POST with "ip" (only hex,
#   ":", ".", "/", "_" accepted, else {"status": "Not an IP address!"}), runs configd
#   `filter find_table_references` (a pf table test over all aliases) and returns
#   {"status": "ok", "matches": ["<alias>", ...]}. It changes nothing; POST is only the
#   controller's calling convention.
# - Firewall/Api/FilterController::getInterfaceListAction: {"floating"|"groups"|"interfaces"|"any":
#   {"label", "items": [{"value", "label", "type"}]}} (lo0 omitted).
# - Firewall/Api/GroupController::searchItemAction -> searchBase("ifgroupentry"): rows with
#   ifname, members (comma separated identifiers), sequence; the built-in groups (enc0, openvpn,
#   wireguard) appear with their name as uuid and empty members.
def _stream_addr(response: httpx.Response, which: str) -> tuple[str, int] | None:
    stream = response.extensions.get("network_stream")
    try:
        addr = stream.get_extra_info(which) if stream is not None else None
    except Exception:  # noqa: BLE001 - transport without that information
        return None
    return (str(addr[0]), int(addr[1])) if isinstance(addr, (tuple, list)) and len(addr) >= 2 else None


async def own_source_address(host: OpnsenseHost) -> str | None:
    """``_own_source_address``, asked once per operation (``operation_reads``)."""
    memo = _reads.get()
    if memo is None:
        return await _own_source_address(host)
    return await _once(memo, (str(host.id), "own_source_address", ""), lambda: _own_source_address(host))


async def _own_source_address(host: OpnsenseHost) -> str | None:
    """The address this firewall sees OPNexus's API requests come from (B10): behind NAT or the management tunnel it is
    not what OPNexus knows about itself, so the firewall is asked. Two requests on one keep-alive connection: the first
    tells the firewall address and the local port of this connection, the second lists pf's states for that address
    (`diagnostics/firewall/query_states`, POST, read-only; Diagnostics/Api/FirewallController, core stable/26.7) and the
    state whose source port is our local port is this very connection. Live 2026-10-23 on test-fw-1/3: one ESTABLISHED
    state, src 192.0.2.10 = the OPNexus server, port preserved by Docker's NAT.

    None when it cannot be told for sure: through the overlay's CONNECT proxy (the local port belongs to the proxy
    connection), a NAT that rewrote the port, or an API key without the states privilege (that raises
    OpnsenseAPIError)."""
    async with _client(host) as http:
        try:
            first = await http.get("/diagnostics/firewall/pf_states")
            first.raise_for_status()
            server = _stream_addr(first, "server_addr")
            if server is None:
                return None
            second = await http.post("/diagnostics/firewall/query_states",
                                     json={"searchPhrase": server[0], "rowCount": 500, "current": 1})
            second.raise_for_status()
            local, server = _stream_addr(second, "client_addr"), _stream_addr(second, "server_addr")
            rows = second.json().get("rows") or []
        except (httpx.HTTPError, ValueError, AttributeError, RecursionError) as exc:
            raise OpnsenseAPIError(f"Zustandstabelle von {host.name} nicht lesbar: {str(exc)[:200]}") from exc
    if local is None or server is None:
        return None

    def same_ip(a, b) -> bool:
        try:
            return ipaddress.ip_address(str(a)) == ipaddress.ip_address(str(b))
        except ValueError:
            return False

    for row in rows if isinstance(rows, list) else []:
        if (isinstance(row, dict) and same_ip(row.get("dst_addr"), server[0]) and str(row.get("dst_port")) == str(server[1])
                and str(row.get("src_port")) == str(local[1]) and str(row.get("state", "")).startswith("ESTABLISHED")):
            try:
                return str(ipaddress.ip_address(str(row.get("src_addr"))))
            except ValueError:
                return None
    return None


async def get_rule_stats(host: OpnsenseHost) -> dict:
    """Per-label counters, already summed over every pf line of a rule. Used for the rule usage sampling
    (rule_hit_service). Live check 2026-10-22 on all three test firewalls (26.7, one with unmigrated legacy
    rules): HTTP 200, ``stats`` has exactly one key per label of ``pfStatistics/rules`` (30/30/25 labels,
    including the 32-hex label of the legacy user rule on the third), and each ``packets`` equals the sum over
    that label's pf lines (differences only by traffic between the two reads)."""
    return await _request(host, "GET", "/firewall/filter_util/rule_stats")


async def find_alias_references(host: OpnsenseHost, ip: str) -> list[str] | None:
    """Names of the aliases (pf tables) that contain ``ip`` right now; None when the firewall
    could not answer (callers then treat table membership as unknown)."""
    data = await _request(host, "POST", "/firewall/alias_util/findReferences", json={"ip": ip})
    if not isinstance(data, dict) or data.get("status") != "ok" or not isinstance(data.get("matches"), list):
        return None
    return [str(name) for name in data["matches"]]


# Diagnostics/Api/FirewallController::killStatesAction (core stable/26.7, live 2026-12-27): POST {"filter": "<ip or net>"} ->
# {"result": "ok", "dropped_states": n}; the filter matches source, destination, NAT and gateway address by network overlap. ACL
# "Diagnostics: Show States".
async def kill_states(host: OpnsenseHost, address: str) -> int:
    """Ends the open connections from or to ``address`` (the caller passes a parsed address or network, nothing else)."""
    data = await _request(host, "POST", "/diagnostics/firewall/kill_states", json={"filter": address})
    if not isinstance(data, dict) or data.get("result") != "ok":
        raise OpnsenseAPIError(f"{host.name}: Verbindungen nicht beendet")
    return int(data.get("dropped_states") or 0)


async def get_filter_interface_list(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/firewall/filter/get_interface_list")


async def search_interface_groups(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/firewall/group/searchItem", params={"rowCount": -1})


async def get_firmware_status(host: OpnsenseHost) -> dict:
    # GET reads cached results. POST would trigger a synchronous probe.
    return await _request(host, "GET", "/core/firmware/status")


async def get_firmware_running(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/core/firmware/running")


async def get_firmware_update_progress(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/core/firmware/upgradestatus")


async def check_firmware_updates(host: OpnsenseHost) -> dict:
    return _mutation_result(await _request(host, "POST", "/core/firmware/check"), "Update-Suche starten", set())


async def reboot_host(host: OpnsenseHost) -> dict:
    return _mutation_result(await _request(host, "POST", "/core/system/reboot"), "Neustart anfordern", set())


async def update_firmware(host: OpnsenseHost) -> dict:
    # Stable package updates within the current major release.
    return _mutation_result(await _request(host, "POST", "/core/firmware/update"), "Firmware-Update anfordern", set())


# ── Plugins (1.47, B-4): the ONLY writing function for packages ─────────────────────────────────────────────────
# `POST core/firmware/{install|remove|lock|unlock}/{os-...}` (FirmwareController, privilege "System: Firmware" = page-system-firmware-manualupdate). That privilege
# also covers update, upgrade, reboot, poweroff and reinstall, and there is no narrower one, so the protection is HERE: a fixed list of four actions, and a
# package name that is `os-` plus lower-case letters, digits and `_ . + -` only (no `/`, `%`, `?`, `#`, no upper case, no blank), so the path cannot be bent
# to another action. Tests (test_plugin_client_allowlist, test_no_upgrade_or_reboot_path) keep it that way.
PLUGIN_ACTIONS = frozenset({"install", "remove", "lock", "unlock"})
PLUGIN_NAME = re.compile(r"\Aos-[a-z0-9][a-z0-9_.+-]{0,62}\Z")


async def plugin_action(host: OpnsenseHost, action: str, name: str) -> dict:
    """Hand one plugin action to the firewall. ``{"status": "ok"}`` only means "accepted": the script runs in the background under a non-blocking lock
    (`flock -n`), so a firewall that is busy with another firmware job still answers "ok" and does nothing, and a failure shows only in the log. The caller
    therefore NEVER takes this answer for the result: it watches `running` / `upgradestatus` and proves the result with a fresh `info`
    (services/plugin_job_service.py). A transport error after the request was sent is ``OpnsenseAmbiguousError``: never repeat the call."""
    if action not in PLUGIN_ACTIONS or not isinstance(name, str) or not PLUGIN_NAME.fullmatch(name):
        raise ValueError("plugin action or name not allowed")                  # before any network traffic
    data = await _request(host, "POST", f"/core/firmware/{action}/{name}")
    if not isinstance(data, dict) or str(data.get("status", "")).lower() != "ok":
        raise OpnsenseAPIError(f"The firewall did not accept the plugin action {action}")      # "failure" = GET instead of POST, or an empty name
    return {"msg_uuid": str(data.get("msg_uuid", ""))[:64]}


async def upgrade_firmware(host: OpnsenseHost) -> dict:
    # Major release upgrade. FirmwareController::upgradeAction() is otherwise
    # identical to updateAction() (same `firmware flush` + configd job +
    # {"status": "ok"} shape, same /core/firmware/upgradestatus progress
    # endpoint, same /core/firmware/running gate) - verified against core
    # source github.com/opnsense/core master, FirmwareController.php.
    return _mutation_result(await _request(host, "POST", "/core/firmware/upgrade"), "Major-Upgrade anfordern", set())


# ── Generic service control ─────────────────────────────────────────────
# Core\Api\ServiceController, verified against core source
# (github.com/opnsense/core, master):
# https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/controllers/OPNsense/Core/Api/ServiceController.php
# searchAction() is GET, lists every OPNsense-known service (id/name/
# description/locked/running). start/stop/restartAction($name, $id='')
# are POST-only, `{"result": "ok"}` on success or `{"result": "failed"}`
# (same shape as OpenVPN/WireGuard's reconfigure, not IPsec's `status`).
# search_services() has been live-verified (read-only GET) against
# fw-primary/fw-secondary; start/stop/restart remain mock-only until the
# user explicitly approves a first real call, per this project's
# verification discipline.
async def search_services(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/core/service/search")


def _service_result(data: Any, operation: str) -> dict:
    return _mutation_result(data, operation, {"ok"})


async def start_service(host: OpnsenseHost, name: str, id_: str = "") -> dict:
    path = f"/core/service/start/{name}/{id_}" if id_ else f"/core/service/start/{name}"
    return _service_result(await _request(host, "POST", path), f"Dienst '{name}' starten")


async def stop_service(host: OpnsenseHost, name: str, id_: str = "") -> dict:
    path = f"/core/service/stop/{name}/{id_}" if id_ else f"/core/service/stop/{name}"
    return _service_result(await _request(host, "POST", path), f"Dienst '{name}' stoppen")


async def restart_service(host: OpnsenseHost, name: str, id_: str = "") -> dict:
    path = f"/core/service/restart/{name}/{id_}" if id_ else f"/core/service/restart/{name}"
    return _service_result(await _request(host, "POST", path), f"Dienst '{name}' neustarten")


# ── IPsec (site-to-site, PSK) ────────────────────────────────────────────
# Verified directly against OPNsense core source (github.com/opnsense/core,
# master, fetched 2026-09-08) — see ipsec_deploy_service.py's module
# docstring for the full field-mapping writeup this endpoint list feeds.
# Endpoint-path convention confirmed against
# src/opnsense/mvc/app/library/OPNsense/Mvc/Router.php::parsePath(), the
# exact code that turns "/api/{module}/{controller}/{action}/{params...}"
# into a namespace+class+method call: each segment goes through
# str_replace('_', '', ucwords($segment, '_')), so both "camelCase" and
# "snake_case" URL segments can resolve to the same PHP class/method name
# when the segment has no internal underscores (ucwords only touches the
# very first character in that case) — this is also why the existing
# DNatController mapping ("d_nat") and a hypothetical "dNat" would both
# work. Below uses the camelCase form, matching OPNsense's own published
# API doc examples for these controllers.
#   - ConnectionsController (module "ipsec", controller "connections"):
#     searchConnection/getConnection/addConnection/setConnection/
#     delConnection/toggleConnection, and — same controller, different
#     model paths — searchLocal/getLocal/addLocal/setLocal/delLocal,
#     searchRemote/.../delRemote, searchChild/.../delChild. All confirmed
#     as literal method names in ConnectionsController.php (no separate
#     Local/Remote/Child controller files exist).
#   - PreSharedKeysController (module "ipsec", controller "preSharedKeys"):
#     searchItem/getItem/addItem/setItem/delItem — separate model
#     (OPNsense\IPsec\IPsec), NOT part of Swanctl.
#   - ServiceController (module "ipsec", controller "service"):
#     reconfigureAction, inherited from ApiMutableServiceControllerBase —
#     confirmed it returns {"status": "ok"} on success (no "result" key),
#     dispatched via _mutation_result with an empty results set exactly
#     like apply()/reconfigure_aliases() above.
#
# Field names verified against Swanctl.xml (Connections.Connection,
# locals.local, remotes.remote, children.child) and IPsec.xml
# (preSharedKeys.preSharedKey) — see ipsec_deploy_service.py for the exact
# per-field payload this app sends and why some model fields are
# deliberately omitted (OPNsense's own Add()-populated defaults cover
# them; ApiMutableModelControllerBase::addBase() only overlays the keys we
# actually post).
#
# IPsecProposalField (proposals/esp_proposals) verified against
# FieldTypes/IPsecProposalField.php: it is a BaseListField (Multiple=Y,
# i.e. comma-separated on the wire) whose accepted values are cipher-suite
# key strings such as "aes256-sha256-modp2048", OR the literal "default"
# (OPNsense's own <Default>default</Default> for both proposals and
# esp_proposals) — this app always sends "default" unless the user
# explicitly changes it, which is the same conservative, source-confirmed
# default OPNsense's own UI ships with. NOT verified against a live
# getConnection response (no write/read call was made against a real
# host for this feature — see README/plan), only against the model +
# field-type source.
def _ipsec_result(data: Any, operation: str) -> dict:
    return _mutation_result(data, operation, {"saved"})


async def search_ipsec_connections(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/ipsec/connections/searchConnection")


async def add_ipsec_connection(host: OpnsenseHost, payload: dict) -> dict:
    return _ipsec_result(await _request(host, "POST", "/ipsec/connections/addConnection", json={"connection": payload}), "IPsec-Verbindung anlegen")


async def set_ipsec_connection(host: OpnsenseHost, uuid_: str, payload: dict) -> dict:
    return _ipsec_result(await _request(host, "POST", f"/ipsec/connections/setConnection/{uuid_}", json={"connection": payload}), "IPsec-Verbindung ändern")


async def del_ipsec_connection(host: OpnsenseHost, uuid_: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/ipsec/connections/delConnection/{uuid_}"), "IPsec-Verbindung entfernen", {"deleted", "not found"})


async def add_ipsec_local(host: OpnsenseHost, payload: dict) -> dict:
    return _ipsec_result(await _request(host, "POST", "/ipsec/connections/addLocal", json={"local": payload}), "IPsec-Identität (lokal) anlegen")


async def set_ipsec_local(host: OpnsenseHost, uuid_: str, payload: dict) -> dict:
    return _ipsec_result(await _request(host, "POST", f"/ipsec/connections/setLocal/{uuid_}", json={"local": payload}), "IPsec-Identität (lokal) ändern")


async def del_ipsec_local(host: OpnsenseHost, uuid_: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/ipsec/connections/delLocal/{uuid_}"), "IPsec-Identität (lokal) entfernen", {"deleted", "not found"})


async def add_ipsec_remote(host: OpnsenseHost, payload: dict) -> dict:
    return _ipsec_result(await _request(host, "POST", "/ipsec/connections/addRemote", json={"remote": payload}), "IPsec-Identität (remote) anlegen")


async def set_ipsec_remote(host: OpnsenseHost, uuid_: str, payload: dict) -> dict:
    return _ipsec_result(await _request(host, "POST", f"/ipsec/connections/setRemote/{uuid_}", json={"remote": payload}), "IPsec-Identität (remote) ändern")


async def del_ipsec_remote(host: OpnsenseHost, uuid_: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/ipsec/connections/delRemote/{uuid_}"), "IPsec-Identität (remote) entfernen", {"deleted", "not found"})


async def add_ipsec_child(host: OpnsenseHost, payload: dict) -> dict:
    return _ipsec_result(await _request(host, "POST", "/ipsec/connections/addChild", json={"child": payload}), "IPsec Phase-2 (Child) anlegen")


async def set_ipsec_child(host: OpnsenseHost, uuid_: str, payload: dict) -> dict:
    return _ipsec_result(await _request(host, "POST", f"/ipsec/connections/setChild/{uuid_}", json={"child": payload}), "IPsec Phase-2 (Child) ändern")


async def del_ipsec_child(host: OpnsenseHost, uuid_: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/ipsec/connections/delChild/{uuid_}"), "IPsec Phase-2 (Child) entfernen", {"deleted", "not found"})


async def add_ipsec_psk(host: OpnsenseHost, payload: dict) -> dict:
    return _ipsec_result(await _request(host, "POST", "/ipsec/pre_shared_keys/addItem", json={"preSharedKey": payload}), "IPsec Pre-Shared-Key anlegen")


async def set_ipsec_psk(host: OpnsenseHost, uuid_: str, payload: dict) -> dict:
    return _ipsec_result(await _request(host, "POST", f"/ipsec/pre_shared_keys/setItem/{uuid_}", json={"preSharedKey": payload}), "IPsec Pre-Shared-Key ändern")


async def del_ipsec_psk(host: OpnsenseHost, uuid_: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/ipsec/pre_shared_keys/delItem/{uuid_}"), "IPsec Pre-Shared-Key entfernen", {"deleted", "not found"})


async def ensure_ipsec_enabled(host: OpnsenseHost) -> bool:
    """Switch the service-wide IPsec flag on (`ipsec/connections/isEnabled` /
    `toggle/1`, ConnectionsController — it is NOT part of the service
    controller). Without it the connections are stored but no daemon runs
    (live 26.7.6: is_enabled=false, service status "disabled", yet
    reconfigure answered ok). Returns True when it had to be switched on."""
    data = await _request(host, "GET", "/ipsec/connections/is_enabled")
    if isinstance(data, dict) and data.get("enabled") is True:
        return False
    _mutation_result(await _request(host, "POST", "/ipsec/connections/toggle/1"), "IPsec aktivieren", {"ok"})
    return True


async def reconfigure_ipsec(host: OpnsenseHost) -> dict:
    """`ipsec/service/reconfigure` (ServiceController::reconfigureAction,
    inherited from ApiMutableServiceControllerBase) — soft-reloads a
    running IPsec daemon instead of a full stop/start when possible.
    Deliberately its own call, separate from the 5 config-write calls
    above — see ipsec_deploy_service.py for why this app never bundles it
    silently."""
    await _reload_gate(host)
    return _mutation_result(await _request(host, "POST", "/ipsec/service/reconfigure"), "IPsec-Dienst neu laden", set())


# ── OpenVPN (instance manager, 24.1+ unified model) ─────────────────────
# Verified directly against OPNsense core source (github.com/opnsense/core,
# master, fetched 2026-09-09 by downloading the raw files directly — see
# openvpn_deploy_service.py's module docstring for the full field-mapping
# writeup and scope-decision reasoning this endpoint list feeds.
#   - InstancesController (module "openvpn", controller "instances"),
#     confirmed as literal PHP method names in InstancesController.php
#     (`class InstancesController extends ApiMutableModelControllerBase`,
#     internalModelName = 'instance', internalModelClass =
#     'OPNsense\\OpenVPN\\OpenVPN'):
#       searchAction / getAction / addAction / setAction / delAction /
#       toggleAction (Instances.Instance) — same
#       ApiMutableModelControllerBase base class already relied on for
#       IPsec's Connection, so the same {"result": "saved"/"deleted"/
#       "not found", "uuid": ...} response shape is assumed here too (NOT
#       re-verified against a live response — no call was ever made
#       against a real host for this feature either). toggleAction is
#       unused, same decision IPsec made to skip toggleConnection.
#       searchStaticKeyAction / getStaticKeyAction / addStaticKeyAction /
#       setStaticKeyAction / delStaticKeyAction (StaticKeys.StaticKey,
#       internalModelName 'statickey') — same controller class, same base.
#       genKeyAction (server-side key generation via
#       `configdpRun("openvpn genkey", [$type])`) exists but is
#       deliberately NOT called by this app — the operator supplies their
#       own key material by hand, the exact same philosophy already
#       applied to IPsec's PSK (OPNexus never auto-generates it either).
#   - ServiceController (module "openvpn", controller "service"):
#     reconfigureAction — a hand-rolled `ApiControllerBase` method, NOT
#     inherited from ApiMutableServiceControllerBase like IPsec's. Its
#     body (read directly from source) is
#     `(new Backend())->configdRun('openvpn configure');
#      $this->runInterfaceRegistration(); return ['result' => 'ok'];` —
#     note the response key is "result", NOT "status" like IPsec's
#     reconfigure ({"status": "ok"}) — explicitly checked rather than
#     assumed symmetric, since the plan flagged this exact risk. Dispatched
#     through _mutation_result with results={"ok"} (the "result"-based
#     branch), not the empty-set "status"-based branch IPsec's
#     reconfigure_ipsec() uses.
#
# Field names verified against OpenVPN.xml (Instances.Instance,
# StaticKeys.StaticKey) — see openvpn_deploy_service.py for the exact
# per-field payload this app sends, and the scope decision this drove:
# `role` OptionValues are ONLY "client"/"server" (no legacy
# "p2p_shared_key" mode exists in this unified model), so a working
# instance always needs `cert`/`ca` (ModelRelationFields into OPNsense's
# own certificate store) regardless of role — this app treats those as
# opaque, OPNexus-unvalidated UUID strings the operator supplies (see
# OpenVpnInstance's docstring for why). `tls_key` (also a
# ModelRelationField, -> StaticKeys.StaticKey) is an OPTIONAL
# tls-auth/tls-crypt hardening layer on top of that, which is the one
# piece of "simple secret" auth material this app CAN fully manage itself
# end-to-end (create the StaticKey, inject its UUID) — the closest
# available analogue to IPsec's PSK, even though it isn't a full
# substitute for certificates the way PSK was a full substitute for IKE
# certs/EAP.
def _openvpn_result(data: Any, operation: str) -> dict:
    return _mutation_result(data, operation, {"saved"})


async def search_openvpn_instances(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/openvpn/instances/search")


async def add_openvpn_instance(host: OpnsenseHost, payload: dict) -> dict:
    return _openvpn_result(await _request(host, "POST", "/openvpn/instances/add", json={"instance": payload}), "OpenVPN-Instanz anlegen")


async def set_openvpn_instance(host: OpnsenseHost, uuid_: str, payload: dict) -> dict:
    return _openvpn_result(await _request(host, "POST", f"/openvpn/instances/set/{uuid_}", json={"instance": payload}), "OpenVPN-Instanz ändern")


async def del_openvpn_instance(host: OpnsenseHost, uuid_: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/openvpn/instances/del/{uuid_}"), "OpenVPN-Instanz entfernen", {"deleted", "not found"})


async def add_openvpn_static_key(host: OpnsenseHost, payload: dict) -> dict:
    return _openvpn_result(await _request(host, "POST", "/openvpn/instances/addStaticKey", json={"statickey": payload}), "OpenVPN Static-Key anlegen")


async def set_openvpn_static_key(host: OpnsenseHost, uuid_: str, payload: dict) -> dict:
    return _openvpn_result(await _request(host, "POST", f"/openvpn/instances/setStaticKey/{uuid_}", json={"statickey": payload}), "OpenVPN Static-Key ändern")


async def del_openvpn_static_key(host: OpnsenseHost, uuid_: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/openvpn/instances/delStaticKey/{uuid_}"), "OpenVPN Static-Key entfernen", {"deleted", "not found"})


async def reconfigure_openvpn(host: OpnsenseHost) -> dict:
    """`openvpn/service/reconfigure` (ServiceController::reconfigureAction)
    — runs `configdRun('openvpn configure')` plus interface registration.
    Returns `{"result": "ok"}` (confirmed directly from source — see the
    section comment above for why this is NOT assumed symmetric with
    IPsec's `{"status": "ok"}`), dispatched via _mutation_result with the
    "result"-based branch (results={"ok"})."""
    await _reload_gate(host)
    return _mutation_result(await _request(host, "POST", "/openvpn/service/reconfigure"), "OpenVPN-Dienst neu laden", {"ok"})


# ── WireGuard (core since 24.1, moved out of the os-wireguard plugin) ────
# Verified directly against OPNsense core source (github.com/opnsense/core,
# master, fetched 2026-09-09 by downloading the raw model XML / controller
# PHP files directly — see wireguard_deploy_service.py's module docstring
# for the full field-mapping writeup and scope-decision reasoning this
# endpoint list feeds. IMPORTANT CORRECTION vs. this session's own
# earlier, pre-implementation research (which assumed the same bare
# `addAction`/`setAction`/`delAction` naming OpenVPN's InstancesController
# uses): WireGuard's controllers name every CRUD action after the model it
# targets (`addServerAction`/`setServerAction`/... and
# `addClientAction`/`setClientAction`/...), matching IPsec's
# addConnection/addLocal/... naming convention instead — confirmed by
# reading ServerController.php/ClientController.php directly, not assumed
# from either sibling feature.
#   - ServerController (module "wireguard", controller "server",
#     `class ServerController extends ApiMutableModelControllerBase`,
#     internalModelName 'server', internalModelClass
#     '\OPNsense\Wireguard\Server'): searchServerAction/getServerAction/
#     addServerAction/setServerAction/delServerAction/toggleServerAction —
#     all confirmed as literal PHP method names. toggleServerAction is
#     unused, same decision IPsec/OpenVPN made to skip their own
#     toggle*Action. keyPairAction (`configdRun('wireguard gen_keypair')`)
#     exists but is deliberately NOT called by this app — see below.
#   - ClientController (module "wireguard", controller "client",
#     internalModelName 'client', internalModelClass
#     '\OPNsense\Wireguard\Client'): searchClientAction/getClientAction/
#     addClientAction/setClientAction/delClientAction/toggleClientAction —
#     confirmed as literal PHP method names. Notable, read directly from
#     source: addClientAction(uuid=null) simply calls
#     setClientAction(null) — there is no separate "add" code path.
#     setClientAction($uuid) is where the denormalized peer<->server
#     linkage is actually written: it reads a `client[servers]` POST field
#     (comma-separated Server UUIDs this peer should be attached to),
#     loads a fresh Server model instance, adds/removes this peer's UUID
#     to/from each matching Server's `peers` field accordingly, persists
#     that via `$mdl->serializeToConfig(false, true)` (bypassing normal
#     validation, since the peer's own UUID may be brand new), and ONLY
#     THEN calls the base class's own setBase() to persist the Client
#     record itself — both writes happen inside this ONE POST. On a new
#     peer (uuid was null), setClientAction generates the UUID itself
#     (`$mdl->servers->generateUUID()`, confirmed read directly from
#     source — reusing the SERVER model's UUID pool, not the Client
#     model's own, an OPNsense-internal detail this app doesn't need to
#     care about) and adds `"uuid"` to the response when
#     `result["result"] == "saved"`, same convention as every other
#     addBase()-backed endpoint already relied on elsewhere in this app.
#     delClientAction($uuid) does the mirror-image cleanup: before
#     deleting the Client record, it loops every Server and strips this
#     peer's UUID out of any `peers` list that contains it. CONCRETE
#     CONSEQUENCE for this app's deploy sequence (see
#     wireguard_deploy_service.py): this app NEVER reads or rewrites a
#     Server's `peers` field directly — it only ever needs to (a) create/
#     update the Server first (to know its UUID), then (b) create/update
#     the Client/Peer with `servers` set to that Server's UUID, letting
#     OPNsense's own controller maintain the Server's `peers` list as a
#     side effect; and on delete, deleting the Client/Peer first is
#     sufficient to unlink it from its Server automatically, before the
#     Server itself is deleted. Getting the ORDER wrong (writing the peer
#     before its server exists) would silently produce an unlinked peer
#     instead of an error — `setClientAction`'s loop simply never matches
#     a not-yet-existing server UUID, so the write "succeeds" but never
#     attaches. Also present, unused by this app (v1 doesn't build the
#     config-builder / peer-generator wizard these back):
#     getClientBuilderAction/addClientBuilderAction, listServersAction,
#     getServerInfoAction (UI helper for auto-suggesting a free tunnel
#     address). pskAction (`configdRun('wireguard gen_psk')`) exists but
#     is deliberately NOT called by this app — see below.
#   - ServiceController (module "wireguard", controller "service"):
#     reconfigureAction — a hand-rolled `ApiMutableServiceControllerBase`
#     override (NOT the inherited default), body read directly from
#     source: `$this->runInterfaceRegistration();
#     $backend->configdRun('template reload ...');
#     $backend->configdpRun('wireguard configure'); return ['result' =>
#     'ok'];` (or `['result' => 'failed']` if not a POST). Response key is
#     "result", matching OpenVPN's shape (`{"result": "ok"}`), NOT IPsec's
#     `{"status": "ok"}` — explicitly checked from source rather than
#     assumed symmetric with either sibling feature, dispatched through
#     _mutation_result with the "result"-based branch (results={"ok"}).
#     Also present, unused by this app: showAction (`wg show` live peer/
#     handshake status) — a plausible future read-only status column, out
#     of v1 scope.
#   - GeneralController (module "wireguard", controller "general") exists
#     but is a bare `ApiMutableModelControllerBase` subclass with NO
#     custom action methods of its own — meaning it only exposes whatever
#     that base class provides generically, which this app doesn't call
#     at all. General.xml (`OPNsense\Wireguard\General`, mount
#     `//OPNsense/wireguard/general`) declares exactly one field, a
#     top-level `enabled` (BooleanField, Default 0) — a SEPARATE,
#     service-wide WireGuard on/off master switch that
#     ServiceController's own `$internalServiceEnabled = 'enabled'` /
#     `$internalServiceClass = General::class` tie together for the
#     framework's generic service-status plumbing. NOT INDEPENDENTLY
#     VERIFIED LIVE (26.7.5, 2026-10-09): with General.enabled=0 a deploy
#     writes Server+Peer correctly but NO wg interface comes up and
#     `wireguard/service/show` stays empty, while OPNexus used to report
#     "success". Enabling it (wireguard/general/set + reconfigure) brings
#     wg0 up. wireguard_deploy_service therefore switches it on before the
#     reconfigure (ensure_wireguard_enabled below); undeploy never touches it.
#
# Field names verified against Server.xml/Client.xml (fetched directly,
# not summarized) — see wireguard_deploy_service.py for the exact
# per-field payload this app sends. Two source-confirmed findings that
# drove the "operator supplies all key material" scope decision (the same
# philosophy IPsec/OpenVPN already apply to their own PSK/tls_key):
# Server.pubkey has no <Required> tag AND ServerField.php's only
# actionPostLoadingEvent() override computes cnfFilename/statFilename/
# interface (`wg{instance}`) — there is no crypto derivation anywhere in
# the model/field-type layer, so a public key is never auto-computed from
# a supplied private key server-side. Both `keyPairAction`
# (`wireguard gen_keypair`) and `pskAction` (`wireguard gen_psk`) exist
# purely as convenience endpoints OPNsense's own UI uses; this app
# deliberately never calls either, mirroring the exact reasoning IPsec/
# OpenVPN already documented for skipping their own key-generation
# actions.
def _wireguard_result(data: Any, operation: str) -> dict:
    return _mutation_result(data, operation, {"saved"})


async def add_wireguard_server(host: OpnsenseHost, payload: dict) -> dict:
    return _wireguard_result(await _request(host, "POST", "/wireguard/server/addServer", json={"server": payload}), "WireGuard-Server anlegen")


async def set_wireguard_server(host: OpnsenseHost, uuid_: str, payload: dict) -> dict:
    return _wireguard_result(await _request(host, "POST", f"/wireguard/server/setServer/{uuid_}", json={"server": payload}), "WireGuard-Server ändern")


async def del_wireguard_server(host: OpnsenseHost, uuid_: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/wireguard/server/delServer/{uuid_}"), "WireGuard-Server entfernen", {"deleted", "not found"})


async def add_wireguard_peer(host: OpnsenseHost, payload: dict) -> dict:
    # Wire payload key is "client" (ClientController's internalModelName)
    # even though this app's own naming says "peer" throughout — see the
    # section comment above. The `servers` field (comma-list of Server
    # UUIDs) is what makes OPNsense link this peer to its server(s).
    return _wireguard_result(await _request(host, "POST", "/wireguard/client/addClient", json={"client": payload}), "WireGuard-Peer anlegen")


async def set_wireguard_peer(host: OpnsenseHost, uuid_: str, payload: dict) -> dict:
    return _wireguard_result(await _request(host, "POST", f"/wireguard/client/setClient/{uuid_}", json={"client": payload}), "WireGuard-Peer ändern")


async def del_wireguard_peer(host: OpnsenseHost, uuid_: str) -> dict:
    # delClientAction also strips this peer's UUID from every Server's
    # `peers` list server-side before deleting the Client record itself —
    # see the section comment above. This app never needs a separate call
    # to unlink the peer from its server.
    return _mutation_result(await _request(host, "POST", f"/wireguard/client/delClient/{uuid_}"), "WireGuard-Peer entfernen", {"deleted", "not found"})


async def ensure_wireguard_enabled(host: OpnsenseHost) -> bool:
    """Turn the service-wide WireGuard switch (General.enabled, default 0) on
    if it is off. Returns True when it had to be switched on."""
    data = await _request(host, "GET", "/wireguard/general/get")
    general = data.get("general", {}) if isinstance(data, dict) else {}
    if str(general.get("enabled", "0")) == "1":
        return False
    _mutation_result(
        await _request(host, "POST", "/wireguard/general/set", json={"general": {"enabled": "1"}}),
        "WireGuard-Dienst aktivieren",
        {"saved"},
    )
    return True


async def reconfigure_wireguard(host: OpnsenseHost) -> dict:
    """`wireguard/service/reconfigure` (ServiceController::reconfigureAction)
    — runs interface registration + template reload + `wireguard configure`.
    Returns `{"result": "ok"}` (confirmed directly from source — see the
    section comment above for why this is NOT assumed symmetric with
    IPsec's `{"status": "ok"}`, and matches OpenVPN's shape instead),
    dispatched via _mutation_result with the "result"-based branch
    (results={"ok"})."""
    await _reload_gate(host)
    return _mutation_result(await _request(host, "POST", "/wireguard/service/reconfigure"), "WireGuard-Dienst neu laden", {"ok"})


# ── Trust-Store certificates (Core, Trust/Api/CertController.php) ───────
# Verified directly against OPNsense core source (raw.githubusercontent.com/
# opnsense/core/master/..., fetched 2026-09-09 by downloading Cert.xml and
# CertController.php directly) — see managed_certificate_service.py's
# module docstring for the full field-mapping writeup.
#
# URL SEGMENTS ARE NOT PHP METHOD NAMES: the router strips the `Action`
# suffix, so addAction() is POST /trust/cert/add (the `...Action` URL is a
# 404 — found live 2026-10-09 on 26.7.5, the respx mocks had hidden it).
#
# CertController extends ApiMutableModelControllerBase exactly like
# FilterController/ConnectionsController/etc: searchAction (already used
# via search_certificates() above) / getAction / addAction / setAction /
# delAction, all confirmed as literal PHP method names. addAction/setAction
# both invoke setBaseHook() (confirmed in
# ApiMutableModelControllerBase::addBase()/setBase() — the hook call sites
# were read directly, not assumed), which is where the actual
# internal/external/import/sign_csr/import_csr/reissue/manual branching
# happens and where a UserException (e.g. "Invalid X509 certificate
# provided") gets thrown on bad input — that surfaces as an HTTP error via
# OpnsenseAPIError exactly like every other controller here, so the
# standard {"result":"saved","uuid":...} success shape via _mutation_result
# applies. Trust-Store has NO async/external-network behavior at all (it
# never leaves the local OPNsense host, even for CA-signed certs — that's
# all local OpenSSL operations against the Trust-Store's own local CA
# store) — this is NOT one of the asymmetric ACME response shapes below.
#
# delAction calls checkAndThrowValueInUse() itself (confirmed reading
# CertController::delAction() directly) BEFORE delBase() — deleting an
# in-use cert throws a UserException carrying OPNsense's own "<module> -
# <description> {<reference>}" message, which surfaces as an HTTP error
# this app passes straight through rather than pre-checking itself (per
# the plan).
def _trust_cert_result(data: Any, operation: str) -> dict:
    return _mutation_result(data, operation, {"saved"})


async def add_trust_cert(host: OpnsenseHost, payload: dict) -> dict:
    return _trust_cert_result(await _request(host, "POST", "/trust/cert/add", json={"cert": payload}), "Zertifikat anlegen")


async def set_trust_cert(host: OpnsenseHost, uuid_: str, payload: dict) -> dict:
    return _trust_cert_result(await _request(host, "POST", f"/trust/cert/set/{uuid_}", json={"cert": payload}), "Zertifikat ändern")


async def del_trust_cert(host: OpnsenseHost, uuid_: str) -> dict:
    # NOT dispatched through the {"saved"} results set above — delBase()'s
    # own success shape is {"status": "deleted"}/{"status": "not found"},
    # matching every other del* call in this module (add_alias_item's
    # del_alias_item sibling etc.), so this reuses the same
    # {"deleted", "not found"} results set they all share.
    return _mutation_result(await _request(host, "POST", f"/trust/cert/del/{uuid_}"), "Zertifikat entfernen", {"deleted", "not found"})


async def get_trust_cert(host: OpnsenseHost, uuid_: str) -> dict:
    return await _request(host, "GET", f"/trust/cert/get/{uuid_}")


# ── ACME (Let's Encrypt et al.), os-acme-client plugin ───────────────────
# Verified directly against opnsense/plugins source (raw.githubusercontent.
# com/opnsense/plugins/master/security/acme-client/..., fetched 2026-09-09
# by downloading AcmeClient.xml, AccountsController.php and
# CertificatesController.php directly) — see acme_service.py's module
# docstring for the full field-mapping writeup.
#
# AccountsController (module "acmeclient", controller "accounts",
# `class AccountsController extends ApiMutableModelControllerBase`,
# internalModelName 'accounts.account' path... actually internalModelName
# is 'accounts', getBase/addBase/setBase/delBase all address the
# 'accounts.account' path explicitly per-call): getAction/addAction/
# delAction all confirmed as literal PHP method names — BUT the edit
# action is named updateAction, NOT setAction (explicitly checked, per
# the plan's own warning not to assume symmetry with Trust-Store's
# setAction/IPsec/OpenVPN/WireGuard's setX naming). delAction calls
# delBase('accounts.account', $uuid) — a 2-arg form (vs. Trust-Store's
# checkAndThrowValueInUse()-then-delBase() dance) with no in-use guard of
# its own; deleting an account an AcmeCertificateRequest still references
# is this app's OWN responsibility to prevent (see acme_service.py).
#
# CertificatesController (module "acmeclient", controller "certificates"):
# same shape — getAction/addAction/updateAction/delAction, all confirmed
# as literal PHP method names.
#
# BOTH controllers additionally expose a real action-trigger endpoint
# with the SAME distinctive response shape, confirmed reading the PHP
# directly: registerAction($uuid) (accounts) and signAction($uuid)
# (certificates) both return `{"result": "failed"}` immediately if the
# uuid doesn't resolve to a model node, OR — on any POST that DOES resolve
# — `{"response": <raw configdRun() text>}`, with NO other shape possible
# (there is no third branch). `_acme_action_result()` below is the
# dedicated parser for this (NOT `_mutation_result`, which expects
# "result"/"status" values like "saved"/"ok"/"deleted", never "failed" as
# the ONLY populated key with no accompanying "response").
# registerAction's body literally runs
# `$backend->configdRun("acmeclient register-account {$uuid}")`
# synchronously (this app's request blocks until acme.sh's
# --registeraccount call against the real CA returns) — idempotent on an
# already-registered account, but still a genuine external side effect
# every time it's called, per the plan.
# signAction's body is the same shape but its underlying configd action
# (`acmeclient sign-cert {$uuid}`) is documented (per the plan, verified
# against this plugin's own configd actions in prior research) to fork a
# background daemon and return immediately — so a "response" value here
# is only proof the trigger was accepted, never proof of actual issuance
# success. The real outcome is only knowable by polling
# statusCode/statusLastUpdate/lastUpdate via get_acme_certificate() below,
# AFTER this call returns — see acme_service.py's poll_certificate_status().
def _acme_result(data: Any, operation: str) -> dict:
    return _mutation_result(data, operation, {"saved"})


async def add_acme_account(host: OpnsenseHost, payload: dict) -> dict:
    return _acme_result(await _request(host, "POST", "/acmeclient/accounts/add", json={"account": payload}), "ACME-Account anlegen")


async def update_acme_account(host: OpnsenseHost, uuid_: str, payload: dict) -> dict:
    return _acme_result(await _request(host, "POST", f"/acmeclient/accounts/update/{uuid_}", json={"account": payload}), "ACME-Account ändern")


async def del_acme_account(host: OpnsenseHost, uuid_: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/acmeclient/accounts/del/{uuid_}"), "ACME-Account entfernen", {"deleted", "not found"})


async def get_acme_account(host: OpnsenseHost, uuid_: str) -> dict:
    return await _request(host, "GET", f"/acmeclient/accounts/get/{uuid_}")


async def add_acme_certificate(host: OpnsenseHost, payload: dict) -> dict:
    return _acme_result(await _request(host, "POST", "/acmeclient/certificates/add", json={"certificate": payload}), "ACME-Zertifikatsanfrage anlegen")


async def update_acme_certificate(host: OpnsenseHost, uuid_: str, payload: dict) -> dict:
    return _acme_result(await _request(host, "POST", f"/acmeclient/certificates/update/{uuid_}", json={"certificate": payload}), "ACME-Zertifikatsanfrage ändern")


async def del_acme_certificate(host: OpnsenseHost, uuid_: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/acmeclient/certificates/del/{uuid_}"), "ACME-Zertifikatsanfrage entfernen", {"deleted", "not found"})


async def get_acme_certificate(host: OpnsenseHost, uuid_: str) -> dict:
    return await _request(host, "GET", f"/acmeclient/certificates/get/{uuid_}")


def _acme_action_result(data: Any, operation: str) -> dict:
    """Dedicated parser for register/sign's asymmetric response shape
    ({"result": "failed"} OR {"response": "<raw text>"}) — see the section
    comment above for why this is a THIRD distinct shape after IPsec's
    ({"status": "ok"}) and OpenVPN/WireGuard's ({"result": "ok"}), and
    why `_mutation_result` deliberately isn't reused for it."""
    if not isinstance(data, dict):
        raise OpnsenseAPIError(f"{operation}: keine auswertbare Antwort der Firewall")
    if "response" in data:
        return data
    if str(data.get("result", "")).strip().lower() == "failed":
        raise OpnsenseAPIError(f"{operation}: von der Firewall abgelehnt (Objekt nicht gefunden oder keine POST-Anfrage)")
    raise OpnsenseAPIError(f"{operation}: unerwartete Antwortform der Firewall: {redact_data(data)}")


async def register_acme_account(host: OpnsenseHost, uuid_: str) -> dict:
    """`POST /acmeclient/accounts/register/{uuid}` — REAL, blocking network
    call to the configured external CA (see section comment above). Never
    call this against anything but a respx mock / fully-mocked write path
    in tests/verification."""
    return _acme_action_result(await _request(host, "POST", f"/acmeclient/accounts/register/{uuid_}"), "ACME-Account registrieren")


async def sign_acme_certificate(host: OpnsenseHost, uuid_: str) -> dict:
    """`POST /acmeclient/certificates/sign/{uuid}` — REAL, asynchronous
    network call to the configured external CA (see section comment
    above). The trigger response is NOT proof of successful issuance —
    callers must poll get_acme_certificate() afterwards. Never call this
    against anything but a respx mock / fully-mocked write path in
    tests/verification."""
    return _acme_action_result(await _request(host, "POST", f"/acmeclient/certificates/sign/{uuid_}"), "ACME-Zertifikat ausstellen")


# ── Network inventory (read-only) ────────────────────────────────────────
# Interfaces\Api\{Overview,Assignment,VlanSettings,VipSettings}Controller,
# Routing\Api\SettingsController and Routes\Api\RoutesController, verified
# against core source (github.com/opnsense/core, master) AND live with real
# read-only GETs on OPNsense 26.7.1/26.7.6 (2026-10-09). Shapes: the search*
# calls return {"rows": [...]} (flat dicts with "%"-prefixed display
# counterparts); interfacesInfo rows carry device/identifier/status/ipv4[].
# Caution: vip_settings rows contain the CARP password in plain text — callers
# must drop it (see network_service).
async def get_interfaces_info(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/interfaces/overview/interfacesInfo", params={"rowCount": -1})


async def search_interface_assignments(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/interfaces/assignment/searchItem", params={"rowCount": -1})


async def search_vlans(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/interfaces/vlan_settings/searchItem", params={"rowCount": -1})


async def search_vips(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/interfaces/vip_settings/searchItem", params={"rowCount": -1})


async def search_gateways(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/routing/settings/searchGateway", params={"rowCount": -1})


async def search_static_routes(host: OpnsenseHost) -> dict:
    return await _request(host, "GET", "/routes/routes/searchroute", params={"rowCount": -1})


# ── Network objects (write) ──────────────────────────────────────────────
# One table for the four config objects handled by network_change_service.
# Sources (core master, read 2026-10-09): Interfaces/Api/VlanSettingsController,
# VipSettingsController, Routing/Api/SettingsController (gateways) and
# Routes/Api/RoutesController. Each add/set takes {<body_key>: {fields}}; set/del
# address the item by UUID; nothing takes effect before the object's reconfigure
# call, which answers {"status": "ok"}. The VIP form posts address+prefix as ONE
# field called "network".
# The interface assignment (Interfaces/Api/AssignmentController, model NetworkInterface) is two-step:
# add/set/del only stage the change (a todo file on the firewall); reconfigure ("interface apply") makes
# it real. Its items are addressed by the interface identifier (wan, lan, opt1), not a UUID, and
# deleting one makes OPNsense itself drop every rule/NAT entry that references it.
# `unbound/service/dnsbl` downloads the lists of every active blocklist policy before it answers (P2-18; the real duration is UNCHECKED, live step
# L-C4/P5), so it gets a limit of its own instead of the normal read timeout. A timeout is an ambiguous answer: the change then ends as apply_uncertain.
DNSBL_APPLY_TIMEOUT = 300.0

NETWORK_ITEM_APIS = {
    "vlan": {"body_key": "vlan", "base": "/interfaces/vlan_settings", "add": "addItem", "set": "setItem",
             "del": "delItem", "get": "getItem", "search": "searchItem",
             "reconfigure": "/interfaces/vlan_settings/reconfigure"},
    "vip": {"body_key": "vip", "base": "/interfaces/vip_settings", "add": "addItem", "set": "setItem",
            "del": "delItem", "get": "getItem", "search": "searchItem",
            "reconfigure": "/interfaces/vip_settings/reconfigure"},
    "gateway": {"body_key": "gateway_item", "base": "/routing/settings", "add": "addGateway", "set": "setGateway",
                "del": "delGateway", "get": "getGateway", "search": "searchGateway",
                "reconfigure": "/routing/settings/reconfigure"},
    "route": {"body_key": "route", "base": "/routes/routes", "add": "addroute", "set": "setroute",
              "del": "delroute", "get": "getroute", "search": "searchroute",
              "reconfigure": "/routes/routes/reconfigure"},
    "interface": {"body_key": "interface", "base": "/interfaces/assignment", "add": "addItem", "set": "setItem",
                  "del": "delItem", "get": "getItem", "search": "searchItem",
                  "reconfigure": "/interfaces/assignment/reconfigure"},
    # DNS / DHCP (Unbound/Api/SettingsController, Dnsmasq/Api/SettingsController, Kea/Api/Dhcpv4Controller;
    # reconfigure is the service controller's inherited action). Read 2026-10-09.
    "dns_host": {"body_key": "host", "base": "/unbound/settings", "add": "addHostOverride", "set": "setHostOverride",
                 "del": "delHostOverride", "get": "getHostOverride", "search": "searchHostOverride",
                 "reconfigure": "/unbound/service/reconfigure",
                 # The narrow privilege "Services: Unbound DNS: Edit Host and Domain Override" only lists the snake_case
                 # actions (issue #7/#8); the broad "Services: Unbound" covers both. Current spelling first, see _request_acl.
                 "acl_names": {"add": "add_host_override", "set": "set_host_override", "del": "del_host_override",
                               "get": "get_host_override", "search": "search_host_override"}},
    "dhcp_host": {"body_key": "host", "base": "/dnsmasq/settings", "add": "addHost", "set": "setHost",
                  "del": "delHost", "get": "getHost", "search": "searchHost",
                  "reconfigure": "/dnsmasq/service/reconfigure"},
    "kea_subnet": {"body_key": "subnet4", "base": "/kea/dhcpv4", "add": "addSubnet", "set": "setSubnet",
                   "del": "delSubnet", "get": "getSubnet", "search": "searchSubnet",
                   "reconfigure": "/kea/service/reconfigure"},
    # System / interface devices / DNS+DHCP extras (same controllers pattern; read 2026-10-09).
    "tunable": {"body_key": "sysctl", "base": "/core/tunables", "add": "addItem", "set": "setItem", "del": "delItem",
                "get": "getItem", "search": "searchItem", "reconfigure": "/core/tunables/reconfigure"},
    "cron_job": {"body_key": "job", "base": "/cron/settings", "add": "addJob", "set": "setJob", "del": "delJob",
                 "get": "getJob", "search": "searchJobs", "reconfigure": "/cron/service/reconfigure"},
    "syslog_destination": {"body_key": "destination", "base": "/syslog/settings", "add": "addDestination",
                           "set": "setDestination", "del": "delDestination", "get": "getDestination",
                           "search": "searchDestinations", "reconfigure": "/syslog/service/reconfigure"},
    "gateway_group": {"body_key": "gateway_group", "base": "/routing/group_settings", "add": "add", "set": "set",
                      "del": "del", "get": "get", "search": "search", "reconfigure": "/routing/group_settings/reconfigure"},
    "lagg": {"body_key": "lagg", "base": "/interfaces/lagg_settings", "add": "addItem", "set": "setItem",
             "del": "delItem", "get": "getItem", "search": "searchItem", "reconfigure": "/interfaces/lagg_settings/reconfigure"},
    "bridge": {"body_key": "bridge", "base": "/interfaces/bridge_settings", "add": "addItem", "set": "setItem",
               "del": "delItem", "get": "getItem", "search": "searchItem", "reconfigure": "/interfaces/bridge_settings/reconfigure"},
    "loopback": {"body_key": "loopback", "base": "/interfaces/loopback_settings", "add": "addItem", "set": "setItem",
                 "del": "delItem", "get": "getItem", "search": "searchItem", "reconfigure": "/interfaces/loopback_settings/reconfigure"},
    "gre": {"body_key": "gre", "base": "/interfaces/gre_settings", "add": "addItem", "set": "setItem",
            "del": "delItem", "get": "getItem", "search": "searchItem", "reconfigure": "/interfaces/gre_settings/reconfigure"},
    "vxlan": {"body_key": "vxlan", "base": "/interfaces/vxlan_settings", "add": "addItem", "set": "setItem",
              "del": "delItem", "get": "getItem", "search": "searchItem", "reconfigure": "/interfaces/vxlan_settings/reconfigure"},
    "gif": {"body_key": "gif", "base": "/interfaces/gif_settings", "add": "addItem", "set": "setItem",
            "del": "delItem", "get": "getItem", "search": "searchItem", "reconfigure": "/interfaces/gif_settings/reconfigure"},
    "dns_forward": {"body_key": "dot", "base": "/unbound/settings", "add": "addForward", "set": "setForward",
                    "del": "delForward", "get": "getForward", "search": "searchForward",
                    "reconfigure": "/unbound/service/reconfigure"},
    # DNS over TLS is the SAME model node as the forward (Unbound.xml `dots.dot`, body key "dot"), told apart by its `type`.
    # The *Forward actions search/overlay type=forward, the *Dot actions type=dot (SettingsController, opnsense/core 26.7.10;
    # plan 1.44 F-DNS-1). New calls use snake_case (plan B10); no narrow privilege exists for them, so no `acl_names`.
    "dns_dot": {"body_key": "dot", "base": "/unbound/settings", "add": "add_dot", "set": "set_dot",
                "del": "del_dot", "get": "get_dot", "search": "search_dot",
                "reconfigure": "/unbound/service/reconfigure"},
    "dhcp_range": {"body_key": "range", "base": "/dnsmasq/settings", "add": "addRange", "set": "setRange",
                   "del": "delRange", "get": "getRange", "search": "searchRange",
                   "reconfigure": "/dnsmasq/service/reconfigure"},
    "kea_reservation": {"body_key": "reservation", "base": "/kea/dhcpv4", "add": "addReservation",
                        "set": "setReservation", "del": "delReservation", "get": "getReservation",
                        "search": "searchReservation", "reconfigure": "/kea/service/reconfigure"},
    # 1.44 phase 2: new kinds go BELOW this line, at the end of the table, one section per package with a comment line `# P2-xx` (conflict plan 4.1).
    # P2-05: settings as ONE object per firewall (no uuid, no add/del): `get_path` answers {root: {...}}, `set_path` takes {root: <subtree>} and changes only
    # what the subtree names. Paths from the OPNsense 26.7.10 source (Kea/Api/Dhcpv4Controller, Unbound/Api/SettingsController, Dnsmasq/Api/SettingsController;
    # the three `*/get` answers are in the fixtures). UNCHECKED live: the partial `set` of Kea and dnsmasq (plan 1.44 Phase 2 P8: live step L-B1; Unbound is
    # live-proven, L2.6/P3). The kinds have an EMPTY whitelist until P2-15/16/17 name their fields, so nothing can be written through these entries yet.
    "kea_settings": {"singleton": True, "root": "dhcpv4", "get_path": "/kea/dhcpv4/get", "set_path": "/kea/dhcpv4/set",
                     "reconfigure": "/kea/service/reconfigure"},
    # 1.46 K5: the Kea Control Agent (`general.enabled`, `http_host`, `http_port`), ONE object like the settings above. Controller Kea/Api/CtrlAgentController
    # (ApiMutableModelControllerBase, `internalModelName = 'ctrlagent'`; `getAction` answers {"ctrlagent": {"general": {...}}}, `set` takes the same shape), OPNsense
    # 26.7.10 (stable/26.7); the answer is also a live fixture (kea_ctrl_agent_get.json). The change is applied with the Kea service (`kea/service/reconfigure`
    # re-creates keactrl.conf and the agent's file). The narrow privilege is "Services: DHCP: Kea Ctrl Agent" (`api/kea/ctrl_agent/*`, ACL.xml of the Kea model).
    # UNCHECKED live: a partial `set` (only the named fields change), like the settings of Kea.
    "kea_ctrl_agent": {"singleton": True, "root": "ctrlagent", "get_path": "/kea/ctrl_agent/get", "set_path": "/kea/ctrl_agent/set",
                       "reconfigure": "/kea/service/reconfigure"},
    # 1.46 V2a: the Kea DDNS agent (`general.enabled`, `server_ip`, `server_port`; `manual_config` is only read), ONE object like the settings above. Controller Kea/Api/DdnsController
    # (`internalModelName = 'ddns'`, `getAction` answers {"ddns": {"general": {...}}}, `set` is the inherited one), model KeaDdns.xml, OPNsense 26.7.10 (stable/26.7); the answer is a
    # live fixture (kea_ddns_get.json). The narrow privilege is "Services: DHCP: Kea DDNS" (`api/kea/ddns/*`, `api/kea/service/*`, ACL.xml of the Kea model). UNCHECKED live: the partial `set`.
    "kea_ddns": {"singleton": True, "root": "ddns", "get_path": "/kea/ddns/get", "set_path": "/kea/ddns/set", "reconfigure": "/kea/service/reconfigure"},
    # 1.46 V2a: the DDNS fields of a Kea v4 subnet (`ddns_*` of `subnets.subnet4`, KeaDhcpv4.xml 26.7.10), written through the SAME actions as a `kea_subnet` (`setSubnet/<uuid>`, body key `subnet4`),
    # but as a kind of its own: one field of it is the TSIG secret (`ddns_domain_key_secret`, a Base64Field that `getSubnet` and `searchSubnet` answer in the clear). The kind is `set` only
    # (network_kinds_dhcp.ALLOWED_ACTIONS) and not part of a batch; the secret never leaves this file (see `_SECRET_MARKERS`). UNCHECKED live: a partial `setSubnet` that names only `ddns_*` fields.
    "kea_subnet_ddns": {"body_key": "subnet4", "base": "/kea/dhcpv4", "add": "addSubnet", "set": "setSubnet", "del": "delSubnet", "get": "getSubnet", "search": "searchSubnet",
                        "reconfigure": "/kea/service/reconfigure"},
    "unbound_settings": {"singleton": True, "root": "unbound", "get_path": "/unbound/settings/get", "set_path": "/unbound/settings/set",
                         "reconfigure": "/unbound/service/reconfigure"},
    "dnsmasq_settings": {"singleton": True, "root": "dnsmasq", "get_path": "/dnsmasq/settings/get", "set_path": "/dnsmasq/settings/set",
                         "reconfigure": "/dnsmasq/service/reconfigure"},
    # P2-16: host aliases and access lists of Unbound, domain overrides of dnsmasq (Unbound/Api/SettingsController `*HostAlias`, `*Acl`; Dnsmasq/Api/
    # SettingsController `*Domain`, 26.7.10; the three searches answer with the rows of the fixtures unbound_search_host_alias / unbound_search_acl /
    # dnsmasq_search_domain). The alias follows the host override: the narrow privilege knows only the snake_case spelling (issue #7/#8), the broad one
    # both (`acl_names`, see `_request_acl`); the ACL has no narrow privilege (docs/DESIGN-DNS.md 3.6) and is new, so snake_case only (plan B10).
    "dns_host_alias": {"body_key": "alias", "base": "/unbound/settings", "add": "addHostAlias", "set": "setHostAlias",
                       "del": "delHostAlias", "get": "getHostAlias", "search": "searchHostAlias",
                       "reconfigure": "/unbound/service/reconfigure",
                       "acl_names": {"add": "add_host_alias", "set": "set_host_alias", "del": "del_host_alias",
                                     "get": "get_host_alias", "search": "search_host_alias"}},
    "dns_acl": {"body_key": "acl", "base": "/unbound/settings", "add": "add_acl", "set": "set_acl", "del": "del_acl", "get": "get_acl",
                "search": "search_acl", "reconfigure": "/unbound/service/reconfigure"},
    "dnsmasq_domain": {"body_key": "domainoverride", "base": "/dnsmasq/settings", "add": "addDomain", "set": "setDomain", "del": "delDomain",
                       "get": "getDomain", "search": "searchDomain", "reconfigure": "/dnsmasq/service/reconfigure"},
    # P2-14: own DHCP options and PXE. Controllers Kea/Api/Dhcpv4Controller (options.option) and Dnsmasq/Api/SettingsController (dhcp_options.option,
    # dhcp_boot.boot, dhcp_tags.tag), OPNsense 26.7.10; the *search* paths are live-proven (fixtures kea_search_option, dnsmasq_search_option/boot/tag),
    # the add/set/del/get spellings follow the same snake_case rule as every call since 1.44 (plan B10; the firewall maps them to *Action).
    # UNCHECKED live until L-B2: the body keys ("option", "boot", "tag") and that a narrow API user may call them.
    "kea_option": {"body_key": "option", "base": "/kea/dhcpv4", "add": "add_option", "set": "set_option", "del": "del_option",
                   "get": "get_option", "search": "search_option", "reconfigure": "/kea/service/reconfigure"},
    # 1.45 K1: the HA peers of Kea (`ha_peers.peer`: name, role, url). Controller Kea/Api/Dhcpv4Controller `addPeer/setPeer/getPeer/delPeer/searchPeer`
    # (read from the 26.7.10 source: `addBase("peer", "ha_peers.peer")` etc., body key `peer`). The read already in use (`kea_search_peers`) says `searchPeer`: that
    # spelling is the fallback (`alt_names`) of the snake_case one every new call uses. Measured live (LIVE-K0.md, 2026-12-14, 26.7.10): body key `peer` for add and
    # set, answers {"result": "saved", "uuid"}, {"result": "deleted" | "not found"}, validations under "peer.<field>"; setPeer takes a partial body; getPeer of an
    # unknown uuid answers [] and setPeer of one answers a validation error, never a 404 (the preview checks that the object exists).
    # UNCHECKED: that the snake_case spelling is accepted by a narrow API user (the lab used camelCase and the full user).
    "kea_peer": {"body_key": "peer", "base": "/kea/dhcpv4", "add": "add_peer", "set": "set_peer", "del": "del_peer",
                 "get": "get_peer", "search": "search_peer", "reconfigure": "/kea/service/reconfigure",
                 "alt_names": {"add": "addPeer", "set": "setPeer", "del": "delPeer", "get": "getPeer", "search": "searchPeer"}},
    "dnsmasq_option": {"body_key": "option", "base": "/dnsmasq/settings", "add": "add_option", "set": "set_option", "del": "del_option",
                       "get": "get_option", "search": "search_option", "reconfigure": "/dnsmasq/service/reconfigure"},
    "dnsmasq_boot": {"body_key": "boot", "base": "/dnsmasq/settings", "add": "add_boot", "set": "set_boot", "del": "del_boot",
                     "get": "get_boot", "search": "search_boot", "reconfigure": "/dnsmasq/service/reconfigure"},
    "dnsmasq_tag": {"body_key": "tag", "base": "/dnsmasq/settings", "add": "add_tag", "set": "set_tag", "del": "del_tag",
                    "get": "get_tag", "search": "search_tag", "reconfigure": "/dnsmasq/service/reconfigure"},
    # P2-18: the DNS blocklist policies of Unbound (Unbound/Api/SettingsController `*Dnsbl`, model `dnsbl.blocklist`; 26.7.10). New calls, so snake_case only
    # (plan B10; the privilege is the broad "Services: Unbound"). Applied with `service/dnsbl` (it downloads the lists: long timeout), NOT with `reconfigure`.
    # UNCHECKED live: the body key, the shape of the answer of `service/dnsbl` and its duration (plan P5, live step L-C4).
    "dns_dnsbl": {"body_key": "blocklist", "base": "/unbound/settings", "add": "add_dnsbl", "set": "set_dnsbl", "del": "del_dnsbl", "get": "get_dnsbl",
                  "search": "search_dnsbl", "reconfigure": "/unbound/service/dnsbl", "reconfigure_timeout": DNSBL_APPLY_TIMEOUT},
    # 1.46 V3a: the DHCP relay (DHCRelay/Api/SettingsController, opnsense/core 26.7.10: `searchRelay|getRelay|addRelay|setRelay|delRelay` with body key `relay` on
    # `relays`, `searchDest|getDest|addDest|setDest|delDest` with body key `destination` on `destinations`; applied with `DHCRelay/Api/ServiceController::reconfigureAction`,
    # POST only, `configd dhcrelay configure`; the whole `api/dhcrelay/*` is one privilege, `page-services-dhcprelay`). The read of both searches is in use since 1.44 under
    # the camelCase spelling (`dhcrelay_search_relays`), so that spelling is the fallback (`alt_names`) of the snake_case one every new call uses.
    # UNCHECKED live: that the snake_case spelling is accepted by a narrow API user and that the add/set answers have the usual shape (no relay in the lab so far).
    "dhcrelay_dest": {"body_key": "destination", "base": "/dhcrelay/settings", "add": "add_dest", "set": "set_dest", "del": "del_dest",
                      "get": "get_dest", "search": "search_dest", "reconfigure": "/dhcrelay/service/reconfigure",
                      "alt_names": {"add": "addDest", "set": "setDest", "del": "delDest", "get": "getDest", "search": "searchDest"}},
    "dhcrelay_relay": {"body_key": "relay", "base": "/dhcrelay/settings", "add": "add_relay", "set": "set_relay", "del": "del_relay",
                       "get": "get_relay", "search": "search_relay", "reconfigure": "/dhcrelay/service/reconfigure",
                       "alt_names": {"add": "addRelay", "set": "setRelay", "del": "delRelay", "get": "getRelay", "search": "searchRelay"}},
}


def _nest(fields: dict) -> dict:
    """{"option_data.routers": "x"} -> {"option_data": {"routers": "x"}} (the wire form of Kea's option block)."""
    out: dict = {}
    for key, value in fields.items():
        head, _, tail = key.partition(".")
        if tail:
            out.setdefault(head, {})[tail] = value
        else:
            out[key] = value
    return out


def _nest_deep(fields: dict) -> dict:
    """{"general.interfaces": "lan,opt1", "advanced.logqueries": "1"} -> {"general": {"interfaces": "lan,opt1"}, "advanced": {"logqueries": "1"}}: the
    wire form of a partial settings set, with a dotted path of any depth (``_nest`` goes one level only, for Kea's option block). Two paths that
    conflict (one is the parent of the other) raise ``ValueError`` naming the path: they cannot both be sent."""
    out: dict = {}
    for key, value in fields.items():
        node = out
        *parents, leaf = key.split(".")
        for part in parents:
            node = node.setdefault(part, {})
            if not isinstance(node, dict):
                raise ValueError(key)       # a value was already set where this path needs a section
        if isinstance(node.get(leaf), dict):
            raise ValueError(key)           # this path is the section of paths set before
        node[leaf] = value
    return out


def _subtree(node: dict, paths) -> dict:
    """Only the dotted ``paths`` of a nested answer, in the same nesting (a path the answer lacks is left out). Anything else - a secret next to a
    setting - never leaves this function."""
    out: dict = {}
    for path in paths:
        *parents, leaf = path.split(".")
        src = node
        for part in parents:
            src = src.get(part) if isinstance(src, dict) else None
        if isinstance(src, dict):
            if leaf in src:
                dst = out
                for part in parents:
                    dst = dst.setdefault(part, {})
                dst[leaf] = src[leaf]
    return out


def _item_key(api: dict, action: str) -> str:
    return f"{api['base']}/{(api.get('acl_names') or api)[action]}"


def _item_paths(api: dict, action: str, uuid: str | None = None) -> tuple[str, ...]:  # noqa: E501
    """The URL of one table action, in every spelling the firewall's ACL may know (see _request_acl)."""
    names = [api["acl_names"][action]] if api.get("acl_names") else []
    names.append(api[action])
    if api.get("alt_names"):
        names.append(api["alt_names"][action])      # the other spelling of the same action (the firewall maps both; the ACL of a narrow user may know one)
    paths = [f"{api['base']}/{name}" + (f"/{uuid}" if uuid else "") for name in names]
    if api.get("acl_names") and action == "search":
        # The ACL patterns of the narrow privilege end in "/*", which OPNsense matches against the URL INCLUDING the
        # query string: ".../search_host_override?rowCount=-1" is refused (403), ".../search_host_override/?rowCount=-1"
        # is allowed. The slash costs nothing for the broad privilege.
        paths[0] += "/"
    return tuple(paths)


# A kind with a secret field whose value the firewall answers in the clear (1.46 V2a: the TSIG secret of a Kea subnet): {kind: {secret field: the flag that says "it is set"}}.
# `get_network_item` replaces the value by "" and adds the flag ("1" / "0") BEFORE the answer leaves this module, so no caller (the flow, the form, the audit, the cache) ever sees the value.
_SECRET_MARKERS = {"kea_subnet_ddns": {"ddns_domain_key_secret": "ddns_domain_key_secret_set"}}


def _mask_secrets(kind: str, item: dict) -> dict:
    """``item`` without the secret values and with the flags. An empty answer (an unknown uuid answers `[]`) stays empty: "not found" is still told from it."""
    if not item:
        return item
    out = dict(item)
    for field, flag in _SECRET_MARKERS[kind].items():
        value = out.get(field)
        out[flag] = "1" if isinstance(value, str) and value.strip() else "0"
        if field in out:
            out[field] = ""
    return out


async def get_network_item(host: OpnsenseHost, kind: str, uuid: str | None) -> dict:
    api = NETWORK_ITEM_APIS[kind]
    if api.get("singleton"):
        raise ValueError(f"{kind} is a settings object: use get_settings_item")
    data = await _request_acl(host, "GET", _item_paths(api, "get", uuid), remember_as=_item_key(api, "get"))
    item = data.get(api["body_key"]) if isinstance(data, dict) else None
    item = item if isinstance(item, dict) else {}
    return _mask_secrets(kind, item) if kind in _SECRET_MARKERS else item


async def get_settings_item(host: OpnsenseHost, kind: str, paths) -> dict:
    """The settings object of a ``singleton`` kind, reduced to the dotted ``paths`` (the whitelist of the kind), in the nesting the firewall uses
    (select fields as {option: {value, selected}}). Nothing outside ``paths`` is returned."""
    api = NETWORK_ITEM_APIS[kind]
    if not api.get("singleton"):
        raise ValueError(f"{kind} is not a settings object")
    data = await _request(host, "GET", api["get_path"])
    node = data.get(api["root"]) if isinstance(data, dict) else None
    return _subtree(node, paths) if isinstance(node, dict) else {}


async def write_settings_item(host: OpnsenseHost, kind: str, fields: dict) -> dict:
    """Change the settings of a ``singleton`` kind: POST ``set_path`` with ONLY the named fields, nested by their dotted paths. There is no add and
    no delete; what the subtree does not name stays as it is."""
    api = NETWORK_ITEM_APIS[kind]
    if not api.get("singleton"):
        raise ValueError(f"{kind} is not a settings object")
    return _mutation_result(await _request(host, "POST", api["set_path"], json={api["root"]: _nest_deep(fields)}), "Einstellungen ändern", {"saved"})


async def write_network_item(host: OpnsenseHost, kind: str, action: str, uuid: str | None, fields: dict) -> dict:
    api = NETWORK_ITEM_APIS[kind]
    if api.get("singleton"):
        raise ValueError(f"{kind} is a settings object: use write_settings_item")
    if action == "add":
        return _mutation_result(
            await _request_acl(host, "POST", _item_paths(api, "add"), remember_as=_item_key(api, "add"), json={api["body_key"]: _nest(fields)}),
            "Objekt anlegen", {"saved"})
    if action == "set":
        return _mutation_result(
            await _request_acl(host, "POST", _item_paths(api, "set", uuid), remember_as=_item_key(api, "set"), json={api["body_key"]: _nest(fields)}),
            "Objekt ändern", {"saved"})
    return _mutation_result(
        await _request_acl(host, "POST", _item_paths(api, "del", uuid), remember_as=_item_key(api, "del")),
        "Objekt entfernen", {"deleted"})


async def reconfigure_network(host: OpnsenseHost, kind: str) -> dict:
    if NETWORK_ITEM_APIS[kind]["reconfigure"].startswith(("/interfaces/", "/routing/", "/routes/")):      # the others only restart a service
        await _reload_gate(host)
    else:
        await _before_reload(host)
    api = NETWORK_ITEM_APIS[kind]
    # an apply that downloads (dnsbl) takes long: only the READ may wait that long, connecting and sending keep the normal limit (L1)
    extra = {"timeout": httpx.Timeout(runtime_settings.value("opnsense_timeout"), read=api["reconfigure_timeout"])} if api.get("reconfigure_timeout") else {}
    return _mutation_result(await _request(host, "POST", api["reconfigure"], **extra), "Änderung anwenden", set())


async def list_network_item_uuids(host: OpnsenseHost, kind: str) -> list[str]:
    api = NETWORK_ITEM_APIS[kind]
    if api.get("singleton"):
        raise ValueError(f"{kind} is a settings object")
    data = await _request_acl(host, "GET", _item_paths(api, "search"), params={"rowCount": -1})
    rows = data.get("rows", []) if isinstance(data, dict) else []
    return [str(r.get("uuid")) for r in rows if isinstance(r, dict) and r.get("uuid")]


async def interface_changes_pending(host: OpnsenseHost) -> bool:
    """True while staged interface changes wait for an apply (AssignmentController::pendingAction).
    Our own apply would apply those too, so a change must not start on top of them."""
    data = await _request(host, "GET", "/interfaces/assignment/pending")
    return isinstance(data, dict) and data.get("status") == "pending"


async def _search_all(host: OpnsenseHost, *paths: str) -> dict:
    return await _request_acl(host, "GET", paths, params={"rowCount": -1})


async def search_dns_hosts(host: OpnsenseHost) -> dict:
    return await _search_all(host, "/unbound/settings/search_host_override/", "/unbound/settings/searchHostOverride")


# ── DNS (1.44) ─────────────────────────────────────────────────────────────
# Calls of the DNS strand (Unbound): WP-01, 02, 03, 10, 12a, 17 each append their functions at the END of this block
# (just above the end marker), never in the middle, so parallel branches merge without conflicts. New calls use snake_case
# paths; `acl_names` only where a narrow privilege exists (plan 1.44, B10). Mock answers come from
# backend/tests/fixtures/opnsense_26_7/.
async def unbound_service_status(host: OpnsenseHost) -> dict:
    """`unbound/service/status` (ServiceController, opnsense/core 26.7.10): {"status": "running"|"stopped"|...}. It sits under the
    same privilege as `unbound/service/reconfigure` ("Services: Unbound", page-services-unbound; the narrow "Edit Host and Domain
    Override" privilege lists only settings/*_host_override|*_host_alias|*_domain_override, ACL.xml), so a 403 here means the API
    user could save an override but not apply it (F-DNS-2). Read-only GET; the answer is not used, only whether it is allowed."""
    return await _request(host, "GET", "/unbound/service/status")




# DNS inventory (WP-12a), read only. Paths from the OPNsense 26.7.10 source (Unbound/Api/SettingsController, Dnsmasq/Api/SettingsController)
# and read live on test-fw-1/-3 (fixtures unbound_settings_get / unbound_search_forward / unbound_search_dot / dnsmasq_settings_get).
async def unbound_settings(host: OpnsenseHost) -> dict:
    """The whole Unbound model in one answer: `GET /unbound/settings/get` -> {"unbound": {general, advanced, acls, dnsbl, forwarding,
    dots, hosts, aliases}}. Select fields come as {option: {value, selected}}, an empty array container as []. Can be large (many
    blocklist URLs) and then breaks under kernel TLS (plan P10); the caller falls back to the single searches. No narrow privilege
    covers it (a 403 means: use `search_dns_hosts`). The answer is never stored as it is: dns_inventory keeps a whitelist."""
    return await _request(host, "GET", "/unbound/settings/get")


async def unbound_search_forward(host: OpnsenseHost) -> dict:
    """Forwards of type `forward` only (`searchForward` filters the type; DNS over TLS is `searchDot`)."""
    return await _search_all(host, "/unbound/settings/search_forward")


async def unbound_search_dot(host: OpnsenseHost) -> dict:
    return await _search_all(host, "/unbound/settings/search_dot")


# DNS diagnostics (WP-17), both read only. Paths and answers from the OPNsense 26.7.10 source (Unbound/Api/DiagnosticsController.php,
# scripts/unbound/wrapper.py, scripts/unbound-dnsbl/dnsbl_match.py) and, for `stats`, read live on test-fw-1 (fixture unbound_diagnostics_stats).
async def unbound_stats(host: OpnsenseHost) -> dict:
    """`GET /unbound/diagnostics/stats` -> {"status": "ok", "data": {...}} (`unbound-control stats_noreset`: nothing is reset) or {"status": "failed"}
    when Unbound does not run. The caller keeps three sums of `data.total.num`; the rest (per-thread numbers, times) is dropped there."""
    return await _request(host, "GET", "/unbound/diagnostics/stats")


async def unbound_test_blocklist(host: OpnsenseHost, domain: str) -> dict:
    """`POST /unbound/diagnostics/test_blocklist` with {"domain": ...}: matches the name against the blocklist file the firewall already holds
    (dnsbl_match.py reads /var/unbound/data/dnsbl.json, no lookup, nothing written). `src` stays at its default 127.0.0.1. Answer from the source:
    {"status": "OK", "action": "Block"|"Pass", "policy": {...}}; read live on a lab firewall without a blocklist file: {"status": "error"} (the shape
    with a policy is not live-verified: the lab has no blocklist)."""
    return await _request(host, "POST", "/unbound/diagnostics/test_blocklist", json={"domain": domain}, timeout=DIAGNOSTIC_TIMEOUT)
# ── end DNS (1.44) ─────────────────────────────────────────────────────────


# ── DNS (1.44 P2) ──────────────────────────────────────────────────────────
# Calls of the DNS packages of phase 2 (P2-12, 16, 17, 18, 21). A package adds its functions below, under a comment line `# P2-xx`, and nothing else
# in this file; its answers come from tests/fixtures/opnsense_26_7/. Empty until then (P2-00).

# P2-12
async def unbound_dumpinfra(host: OpnsenseHost) -> dict:
    """The infra cache of Unbound, `GET /unbound/diagnostics/dumpinfra` -> {"status", "data": [{ip, host, ttl, rtt, lame, ...}]} (keys live, fixture
    unbound_diagnostics_dumpinfra.json). It lists every server Unbound has talked to; the caller keeps only the configured upstreams. Read only."""
    return await _request(host, "GET", "/unbound/diagnostics/dumpinfra")


async def unbound_listlocaldata(host: OpnsenseHost) -> dict:
    """The effective local data of Unbound, `GET /unbound/diagnostics/listlocaldata` -> {"status", "data": [{name, ttl, type, rrtype, value}]} (fixture
    unbound_diagnostics_listlocaldata.json). Can carry the names of DHCP clients (`regdhcp`): the caller filters, cuts, audits and never stores it."""
    return await _request(host, "GET", "/unbound/diagnostics/listlocaldata")


# P2-16


# P2-17


# P2-18


# P2-21
# ── end DNS (1.44 P2) ──────────────────────────────────────────────────────


async def search_dhcp_hosts(host: OpnsenseHost) -> dict:
    return await _search_all(host, "/dnsmasq/settings/searchHost")


async def search_kea_subnets(host: OpnsenseHost) -> dict:
    return await _search_all(host, "/kea/dhcpv4/searchSubnet")


async def search_kea_reservations(host: OpnsenseHost) -> dict:
    return await _search_all(host, "/kea/dhcpv4/searchReservation")


async def search_network_objects(host: OpnsenseHost, kind: str) -> list[dict]:
    api = NETWORK_ITEM_APIS[kind]
    data = await _request_acl(host, "GET", _item_paths(api, "search"), params={"rowCount": -1})
    rows = data.get("rows", []) if isinstance(data, dict) else []
    return [r for r in rows if isinstance(r, dict)]


# ── ZFS snapshots (Core/Api/SnapshotsController, read 2026-10-09) ────────
# Not a config object: flat form fields instead of {body_key: {...}}, no reconfigure, and the answers are
# free-form ("OK" strings / {"status": ...}), so callers confirm by listing again.
async def list_snapshots(host: OpnsenseHost) -> list[dict]:
    data = await _request(host, "GET", "/core/snapshots/search", params={"rowCount": -1})
    rows = data.get("rows", []) if isinstance(data, dict) else []
    return [r for r in rows if isinstance(r, dict)]


async def create_snapshot(host: OpnsenseHost, name: str, note: str = "") -> None:
    data = await _request(host, "POST", "/core/snapshots/add", json={"name": name, "note": note})
    if isinstance(data, dict) and (data.get("validations") or str(data.get("status", "")).lower() == "failed"):
        raise OpnsenseAPIError(f"Snapshot anlegen von Firewall nicht bestätigt: {redact_data(data)}")


async def activate_snapshot(host: OpnsenseHost, uuid: str) -> None:
    """Boot environment for every following start (bectl activate, not -t); takes effect at the next reboot."""
    data = await _request(host, "POST", f"/core/snapshots/activate/{uuid}")
    if isinstance(data, dict) and (data.get("validations") or str(data.get("status", "")).lower() == "failed"):
        raise OpnsenseAPIError(f"Snapshot aktivieren von Firewall nicht bestätigt: {redact_data(data)}")


async def delete_snapshot(host: OpnsenseHost, uuid: str) -> None:
    data = await _request(host, "POST", f"/core/snapshots/del/{uuid}")
    if isinstance(data, dict) and (data.get("validations") or str(data.get("status", "")).lower() == "failed"):
        raise OpnsenseAPIError(f"Snapshot löschen von Firewall nicht bestätigt: {redact_data(data)}")


# ── Diagnostics (Diagnostics/Api/{Ping,Traceroute,Portprobe,DnsDiagnostics}Controller, read + live 2026-10-09) ──
# Traceroute/portprobe/DNS answer synchronously to the same "set" call that validates the form:
#   {"result": "ok", "response": {...}} or {"result": "failed", "validations": {"<model>.settings.<field>": "..."}}.
# Ping is a job: set (returns a uuid) -> start -> searchJobs shows live counters -> stop -> remove.
# A probe to a closed/blackholed port takes the firewall 10 s, so these calls need a longer timeout.
DIAGNOSTIC_TIMEOUT = 40.0


async def diagnostic_set(host: OpnsenseHost, path: str, model: str, settings: dict) -> dict:
    data = await _request(host, "POST", path, json={model: {"settings": settings}}, timeout=DIAGNOSTIC_TIMEOUT)
    if not isinstance(data, dict):
        raise OpnsenseAPIError("Diagnose: keine auswertbare Antwort der Firewall")
    if data.get("result") != "ok":
        raise OpnsenseDiagnosticRejected(data.get("validations") or {})
    return data


class OpnsenseDiagnosticRejected(OpnsenseAPIError):
    """The firewall refused the input (its own validation); carries {field: message}."""

    def __init__(self, validations: dict):
        super().__init__("Eingabe von der Firewall abgelehnt")
        self.validations = validations


async def ping_job_start(host: OpnsenseHost, settings: dict) -> str:
    data = await diagnostic_set(host, "/diagnostics/ping/set", "ping", settings)
    job = data.get("uuid")
    if not job:
        raise OpnsenseAPIError("Ping: die Firewall hat keine Job-ID geliefert")
    started = await _request(host, "POST", f"/diagnostics/ping/start/{job}", timeout=DIAGNOSTIC_TIMEOUT)
    if not isinstance(started, dict) or started.get("status") != "ok":
        await ping_job_remove(host, job)
        raise OpnsenseAPIError("Ping: der Job konnte nicht gestartet werden")
    return job


async def ping_job_state(host: OpnsenseHost, job: str) -> dict | None:
    data = await _request(host, "GET", "/diagnostics/ping/searchJobs", params={"rowCount": -1})
    rows = data.get("rows", []) if isinstance(data, dict) else []
    return next((r for r in rows if isinstance(r, dict) and r.get("id") == job), None)


async def ping_job_stop(host: OpnsenseHost, job: str) -> None:
    await _request(host, "POST", f"/diagnostics/ping/stop/{job}")


async def ping_job_remove(host: OpnsenseHost, job: str) -> None:
    await _request(host, "POST", f"/diagnostics/ping/remove/{job}")


# ── DHCP (1.44) ────────────────────────────────────────────────────────────
# Calls of the DHCP strand (dnsmasq, Kea, ISC read-only): WP-08, 10, 11, 14 each append their functions at the END of this block
# (end of the file), never in the middle. Never read or return secrets (Kea DDNS key, HA-sync password); leases are never stored.
# Mock answers come from backend/tests/fixtures/opnsense_26_7/.


async def search_dhcp_ranges(host: OpnsenseHost) -> dict:
    """dnsmasq DHCP ranges (WP-08). Row shape live on 26.7.10 (fixture dnsmasq_search_range.json); snake_case path as in plan B10,
    both spellings reach the same action (DESIGN-DHCP 1.2). dnsmasq has no narrow read privilege, so no `acl_names` variant."""
    return await _search_all(host, "/dnsmasq/settings/search_range")


async def dnsmasq_settings(host: OpnsenseHost) -> dict:
    """dnsmasq settings, `GET /dnsmasq/settings/get` -> {"dnsmasq": {...}}; shape in fixture dnsmasq_settings_get.json. The one reader for the
    DHCP side (WP-11: `enable`, `dhcp_ranges`) and the DNS side (WP-12a: `enable`, `port`, `regdhcp`, `regdhcpstatic`). It returns the raw
    answer and does not filter: callers read named fields only (a whitelist each), never the whole model. dnsmasq has no narrow read privilege."""
    return await _request(host, "GET", "/dnsmasq/settings/get")


async def kea_dhcpv4_settings(host: OpnsenseHost) -> dict:
    """Kea DHCPv4 settings (WP-11), `GET /kea/dhcpv4/get`; shape in fixture kea_dhcpv4_get.json. Callers read `general` only,
    never the DDNS key."""
    return await _request(host, "GET", "/kea/dhcpv4/get")


async def isc_leases(host: OpnsenseHost, *, row_count: int = -1) -> dict:
    """ISC dhcpd leases of the plugin os-isc-dhcp (WP-11), `GET /dhcpv4/leases/search_lease`. 404 = plugin not installed, 403 = no
    privilege. The rows carry MAC addresses and host names: callers must not store or log them (detection asks for one row only)."""
    return await _request(host, "GET", "/dhcpv4/leases/search_lease", params={"rowCount": row_count})


async def dnsmasq_leases(host: OpnsenseHost, *, row_count: int = -1) -> dict:
    """dnsmasq leases (WP-14), `GET /dnsmasq/leases/search` -> {"rows": [...], "interfaces": {...}} (envelope live, row keys from the
    OPNsense 26.7.10 source: fixture dnsmasq_leases_search.json). Rows carry MAC addresses and host names: never stored, never logged.
    Whether `rowCount` is honoured is unchecked (the caller caps the rows again)."""
    return await _request(host, "GET", "/dnsmasq/leases/search", params={"rowCount": row_count})


async def kea_leases4(host: OpnsenseHost, *, row_count: int = -1) -> dict:
    """Kea DHCPv4 leases (WP-14), `GET /kea/leases4/search` (NOT `/kea/leases/search`, which answers 404) -> {"rows", "stats", "interfaces"}
    (fixture kea_leases4_search.json, row keys from the 26.7.10 source). Same rules as `dnsmasq_leases`."""
    return await _request(host, "GET", "/kea/leases4/search", params={"rowCount": row_count})


async def kea_delete_lease4(host: OpnsenseHost, address: str) -> dict:
    """Forget ONE Kea DHCPv4 lease (1.46 K6), `POST /kea/leases4/delLease/{ips}`. Source: opnsense/core 26.7.10 `Kea/Api/LeasesController::delLeaseAction($ips)` (the
    action of `Leases4Controller`): it answers `{"status": "error", "message": ...}` for a non-POST or an empty address, runs `configctl kea delete lease <ips>`
    (`scripts/kea/del_kea_leases.py`: the address list is comma separated, one `lease4-del {"ip-address": ...}` to the control socket of Kea per address) and answers
    `{"status": "ok"}`, or raises a UserException ("Failed to delete lease(s): <ip>: <text of Kea>") when Kea refuses (for example: no such lease). The ACL pattern of
    "Services: DHCP: Kea(v4)" is `api/kea/leases4/*`, so the same privilege that reads the table deletes. OPNexus passes exactly ONE address that it has parsed
    as an IPv4 address itself, never a list. A client that holds the lease keeps its address until it renews; Kea may then give the address to another client."""
    ipaddress.IPv4Address(address)      # a text that is no IPv4 address never goes into a path
    data = await _request(host, "POST", f"/kea/leases4/delLease/{address}")
    if not isinstance(data, dict) or str(data.get("status", "")).strip().lower() != "ok":
        raise OpnsenseAPIError("Lease löschen von Firewall nicht bestätigt")
    return data


KEA_LOG_PATH = "/diagnostics/log/core/kea"
KEA_LOG_TIMEOUT = 20.0       # the answer is a few hundred lines; the default read timeout of 10 s is tight on a busy firewall


async def kea_log_ha(host: OpnsenseHost, *, row_count: int) -> dict:
    """The HA lines of the Kea log (1.45 K4), `POST /diagnostics/log/core/kea` with the search phrase `HA_` (a plain, case-insensitive substring; no
    regular expression; fixtures kea_log_ha_states_primary / _standby, live 26.7.10). A read although it is a POST (the path is under `/diagnostics/`).
    The right needed is `page-diagnostics-logs-kea` alone. The answer holds raw log lines, among them per-client lines with MAC addresses and client ids:
    the caller (`kea_ha_state_service`) reduces it on the spot and keeps nothing of it. One call, no paging (paging repeats a row, live). The sibling
    `.../kea/clear` DELETES the log: this function pins the path above and nothing else ever calls it."""
    return await _request(host, "POST", KEA_LOG_PATH, json={"current": 1, "rowCount": row_count, "searchPhrase": "HA_"},
                          timeout=KEA_LOG_TIMEOUT)


# ── DHCP (1.44 P2) ─────────────────────────────────────────────────────────
# Calls of the DHCP packages of phase 2 (P2-07 to P2-15, P2-20). A package adds its functions below, under a comment line `# P2-xx`, and nothing else
# in this file; its answers come from tests/fixtures/opnsense_26_7/. Empty until then (P2-00).

# P2-07


# P2-08


# P2-09
async def kea_search_peers(host: OpnsenseHost) -> dict:
    """The HA peers of Kea DHCPv4, `GET /kea/dhcpv4/searchPeer` (the spelling the lab capture used; `ha_peers.peer`: name, role primary/standby, url; fixture kea_search_peer.json,
    rows derived from the 26.7.10 model: the lab has none). The caller keeps name, role, host and port of the URL, nothing else. The HA settings
    themselves (`ha.*`) come from `kea_dhcpv4_settings`. OPNsense has no call for the running HA state (no status-get): this is configuration only."""
    return await _search_all(host, "/kea/dhcpv4/searchPeer", "/kea/dhcpv4/search_peer")


async def kea_ctrl_agent_settings(host: OpnsenseHost) -> dict:
    """The Kea Control Agent settings, `GET /kea/ctrl_agent/get` -> {"ctrlagent": {"general": {"enabled", "http_host", "http_port"}}} (live
    capture of the lab, 1.45 H6). Callers read these three fields by name, nothing else."""
    return await _request(host, "GET", "/kea/ctrl_agent/get")



# P2-10
# Read-only inventory of the services OPNexus does not manage. Action names from the OPNsense 26.7.10 source (camelCase, like the peer search); UNCHECKED
# live: `searchDest` (the lab has no relay). The Kea DDNS secrets never leave this file: whitelists below, applied before the answer is returned.
KEA_DDNS_ROW_KEYS = ("subnet", "pools", "interface", "%interface", "description", "ddns_forward_zone", "ddns_reverse_zone", "ddns_dns_server", "ddns_dns_port")


KEA_IF_KEY = re.compile(r"[A-Za-z0-9_.:-]{1,64}")      # an interface key as OPNsense names them (lan, opt1, vlan0.10); anything else is dropped
KEA_MAX_IFACES = 32


def _kea_v6_subnet_rows(answer) -> dict:
    """Subnet rows of Kea (v6 and v4 have the same DDNS fields) reduced to KEA_DDNS_ROW_KEYS: the key name, algorithm and `ddns_domain_key_secret` are dropped."""
    rows = answer.get("rows") if isinstance(answer, dict) else None
    if not isinstance(rows, list):
        return {"rows": []}
    return {"rows": [{k: r[k] for k in KEA_DDNS_ROW_KEYS if k in r} for r in rows if isinstance(r, dict)]}


def _node(answer, *path):
    """`answer[path[0]][path[1]]...`, None when any step is no object."""
    for key in path:
        answer = answer.get(key) if isinstance(answer, dict) else None
    return answer


def _kea_ddns_general(answer) -> dict:
    """`ddns.general` of the Kea DHCP-DDNS daemon: enabled, server_ip, server_port. The model has no table of keys (KeaDdns.xml: only `general`); the TSIG key of a zone
    is part of each SUBNET (`ddns_domain_key_*`, KeaDhcpv4.xml), and none of it is read here."""
    general = _node(answer, "ddns", "general")
    if not isinstance(general, dict):
        return {}
    return {k: general.get(k) for k in ("enabled", "server_ip", "server_port")}


def _kea_v6_general(answer) -> dict:
    """`dhcpv6.general` of Kea: enabled and the selected interfaces (keys). Nothing else."""
    general = _node(answer, "dhcpv6", "general")
    if not isinstance(general, dict):
        return {}
    options = general.get("interfaces")
    selected = sorted(k for k, v in options.items() if isinstance(k, str) and KEA_IF_KEY.fullmatch(k) and isinstance(v, dict) and v.get("selected") in (1, "1", True)) \
        if isinstance(options, dict) else []
    return {"enabled": general.get("enabled"), "interfaces": selected[:KEA_MAX_IFACES]}


async def radvd_search_entries(host: OpnsenseHost) -> dict:
    """Router advertisements (radvd), `GET /radvd/settings/searchEntry` (fixture radvd_search_entry.json: envelope live, rows from the model)."""
    return await _search_all(host, "/radvd/settings/searchEntry")


async def dhcrelay_search_relays(host: OpnsenseHost) -> dict:
    """DHCP relay entries, `GET /dhcrelay/settings/searchRelay` (fixture dhcrelay_search_relay.json)."""
    return await _search_all(host, "/dhcrelay/settings/searchRelay")


async def dhcrelay_search_destinations(host: OpnsenseHost) -> dict:
    """DHCP relay destinations, `GET /dhcrelay/settings/searchDest`. UNCHECKED live (fixture dhcrelay_search_dest.json is derived from the model)."""
    return await _search_all(host, "/dhcrelay/settings/searchDest")


async def kea_dhcpv6_search_subnets(host: OpnsenseHost) -> dict:
    """Kea DHCPv6 subnets, `GET /kea/dhcpv6/searchSubnet`, reduced to KEA_DDNS_ROW_KEYS (no DDNS key)."""
    return _kea_v6_subnet_rows(await _search_all(host, "/kea/dhcpv6/searchSubnet"))


async def kea_search_subnet_ddns(host: OpnsenseHost) -> dict:
    """Kea DHCPv4 subnets for their DDNS zones, `GET /kea/dhcpv4/searchSubnet`, reduced to KEA_DDNS_ROW_KEYS (the rows carry `ddns_domain_key_secret`)."""
    return _kea_v6_subnet_rows(await _search_all(host, "/kea/dhcpv4/searchSubnet"))


async def kea_ddns_key_names(host: OpnsenseHost) -> dict:
    """The TSIG key NAME of every Kea subnet, v4 and v6 (1.46 V2a, risk `kea_ddns_key_name_shared`): `GET /kea/dhcpv4/searchSubnet` and `/kea/dhcpv6/searchSubnet`, each row reduced to
    uuid, subnet and `ddns_domain_key_name` AT ONCE. The rows carry `ddns_domain_key_secret` in the clear; it is dropped here, never compared or kept. -> {"v4": [...] | None, "v6": [...] | None}
    (None = that list could not be read, for example no DHCPv6 or a restricted API user)."""
    out: dict = {"v4": None, "v6": None}
    for family, path in (("v4", "/kea/dhcpv4/searchSubnet"), ("v6", "/kea/dhcpv6/searchSubnet")):
        try:
            answer = await _search_all(host, path)
        except OpnsenseAPIError:
            continue
        rows = answer.get("rows") if isinstance(answer, dict) else None
        if isinstance(rows, list):
            out[family] = [{"uuid": str(r.get("uuid") or ""), "subnet": str(r.get("subnet") or "")[:64], "key_name": str(r.get("ddns_domain_key_name") or "").strip()}
                           for r in rows if isinstance(r, dict)]
    return out


async def kea_dhcpv6_settings(host: OpnsenseHost) -> dict:
    """Kea DHCPv6 on/off and interfaces, `GET /kea/dhcpv6/get`, reduced to `enabled` and `interfaces` (fixture kea_dhcpv6_get.json, derived)."""
    return _kea_v6_general(await _request(host, "GET", "/kea/dhcpv6/get"))


async def kea_ddns_settings(host: OpnsenseHost) -> dict:
    """Kea DHCP-DDNS on/off and server address, `GET /kea/ddns/get`, reduced to `enabled`, `server_ip`, `server_port` (no TSIG key)."""
    return _kea_ddns_general(await _request(host, "GET", "/kea/ddns/get"))


# P2-13


# P2-14


# P2-15


# P2-20


# P2-06
# Whether a service the batch change just applied runs (read-only GET `<service>/service/status`, the inherited ServiceController::statusAction:
# {"status": "running"|"stopped"|...}). Paths from the OPNsense 26.7.10 source; read live on the firewalls only for Unbound (fixture
# unbound_service_status.json), UNCHECKED live for Kea and dnsmasq (the live step of the package does it).
SERVICE_STATUS_PATHS = {"unbound": "/unbound/service/status", "dnsmasq": "/dnsmasq/service/status", "kea": "/kea/service/status"}


async def service_status(host: OpnsenseHost, service: str) -> dict:
    return await _request(host, "GET", SERVICE_STATUS_PATHS[service])


# ── Firewall accounts: users, groups, rights, API keys (1.47 B-2a) ───────────────────────────────────────────────────────────────
# AuthController family `auth/user`, `auth/group`, `auth/priv` (opnsense/core 25.1 to master, read for S0 of docs/PLAN-1.47-DESIGN-B2.md; live read
# on 26.7.10 by the P2 probe), right page-system-usermanager for all of it (UNRESTRICTED: whoever holds it can give itself page-all). Before 25.1 there
# is no controller (404). The answers carry the password hash, the API key hashes, the OTP seed in clear: EVERY function here returns what
# ``fw_account_wire`` reduced, never a raw answer (the allow list is the border). Writes always send ``name`` (without it OPNsense skips its
# ``auth sync user`` and the account exists only in the config). A password, an OTP seed or a new API key is NOT written here (B-2b).
ACCOUNTS_RESPONSE_LIMIT = 2 * 1024 * 1024


class AccountsListTooLarge(OpnsenseAPIError):
    """A firewall answered with more accounts than OPNexus accepts (a forged or a broken answer)."""


async def _accounts_rows(host: OpnsenseHost, path: str, **params) -> list:
    resp = await _do_request(host, "GET", path, params={"rowCount": -1, **params})
    if len(resp.content) > ACCOUNTS_RESPONSE_LIMIT:
        raise AccountsListTooLarge(f"{path}: Antwort von {host.name} zu groß")
    try:
        data = resp.json()
    except (ValueError, RecursionError) as exc:
        raise OpnsenseAPIError(f"Ungültige API-Antwort von {host.name} bei {path}") from exc
    rows = data.get("rows") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise OpnsenseAPIError(f"{path}: Keine auswertbare Antwort von {host.name}")
    if len(rows) > fw_account_wire.MAX_ROWS:
        raise AccountsListTooLarge(f"{path}: {host.name} liefert mehr als {fw_account_wire.MAX_ROWS} Zeilen")
    return rows


async def search_fw_users(host: OpnsenseHost) -> list[dict]:
    """The users of the firewall, reduced (``fw_account_wire.reduce_user``)."""
    return [fw_account_wire.reduce_user(row) for row in await _accounts_rows(host, "/auth/user/search")]


async def get_fw_user(host: OpnsenseHost, user_uuid: str) -> dict:
    """One user, reduced, with ``otp_present`` (the only place that reads it). An unknown uuid answers an empty form: OpnsenseNotFoundError."""
    data = await _request(host, "GET", f"/auth/user/get/{quote(user_uuid, safe='')}")
    row = data.get("user") if isinstance(data, dict) else None
    if not isinstance(row, dict) or not str(row.get("name") or "").strip():
        raise OpnsenseNotFoundError(f"Konto {user_uuid} gibt es auf {host.name} nicht")
    return fw_account_wire.reduce_user({**row, "uuid": user_uuid})


async def search_fw_groups(host: OpnsenseHost) -> list[dict]:
    return [fw_account_wire.reduce_group(row) for row in await _accounts_rows(host, "/auth/group/search")]


async def search_fw_privileges(host: OpnsenseHost) -> list[dict]:
    """The rights catalogue of the firewall (id, name, authority)."""
    return [row for row in (fw_account_wire.reduce_priv(r) for r in await _accounts_rows(host, "/auth/priv/search")) if row]


async def search_fw_api_keys(host: OpnsenseHost, username: str | None = None) -> list[dict]:
    """The API keys (no secret in the answer): username, last six characters, id, created, and ``is_management`` for the key OPNexus itself uses here."""
    path = "/auth/user/searchApiKey" + (f"/{quote(username, safe='')}" if username else "")
    return [row for row in (fw_account_wire.reduce_api_key(r, host.api_key) for r in await _accounts_rows(host, path)) if row]


async def add_fw_group(host: OpnsenseHost, payload: dict) -> dict:
    body = fw_account_wire.only_sent(payload, fw_account_wire.SENT_GROUP)
    return _mutation_result(await _request(host, "POST", "/auth/group/add", json={"group": body}), "Gruppe anlegen", {"saved"})


async def set_fw_group(host: OpnsenseHost, group_uuid: str, payload: dict) -> dict:
    body = fw_account_wire.only_sent(payload, fw_account_wire.SENT_GROUP)
    return _mutation_result(await _request(host, "POST", f"/auth/group/set/{quote(group_uuid, safe='')}", json={"group": body}), "Gruppe ändern", {"saved"})


async def del_fw_group(host: OpnsenseHost, group_uuid: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/auth/group/del/{quote(group_uuid, safe='')}"), "Gruppe entfernen", {"deleted", "not found"})


async def add_fw_user(host: OpnsenseHost, payload: dict, *, scrambled_password: bool = True) -> dict:
    """Create a user. It gets a random password nobody knows (``scrambled_password``): a password is set by B-2b, or the account logs in with a key."""
    body = {**fw_account_wire.only_sent(payload, fw_account_wire.SENT_USER), **({"scrambled_password": "1"} if scrambled_password else {})}
    return _mutation_result(await _request(host, "POST", "/auth/user/add", json={"user": body}), "Konto anlegen", {"saved"})


async def set_fw_user(host: OpnsenseHost, user_uuid: str, payload: dict, *, scrambled_password: bool = False) -> dict:
    """Change a user: only the fields sent are changed (the rest, password and keys included, stays)."""
    body = {**fw_account_wire.only_sent(payload, fw_account_wire.SENT_USER), **({"scrambled_password": "1"} if scrambled_password else {})}
    return _mutation_result(await _request(host, "POST", f"/auth/user/set/{quote(user_uuid, safe='')}", json={"user": body}), "Konto ändern", {"saved"})


async def del_fw_user(host: OpnsenseHost, user_uuid: str) -> dict:
    return _mutation_result(await _request(host, "POST", f"/auth/user/del/{quote(user_uuid, safe='')}"), "Konto entfernen", {"deleted", "not found"})


async def scramble_fw_user_password(host: OpnsenseHost, user_uuid: str, name: str) -> dict:
    """Give the user a random password nobody knows (offboarding, a key-only account). Nothing secret travels."""
    return _mutation_result(await _request(host, "POST", f"/auth/user/set/{quote(user_uuid, safe='')}", json={"user": {"name": name, "scrambled_password": "1"}}),
                            "Zufallspasswort setzen", {"saved"})


async def clear_fw_user_otp(host: OpnsenseHost, user_uuid: str, name: str) -> dict:
    """Remove the OTP seed of the user (an empty ``otp_seed``)."""
    return _mutation_result(await _request(host, "POST", f"/auth/user/set/{quote(user_uuid, safe='')}", json={"user": {"name": name, "otp_seed": ""}}),
                            "OTP entfernen", {"saved"})


# ── The three actions that carry a secret (B-2b) ────────────────────────────────────────────────────────────────────────────────
# Shapes read live on OPNsense 26.7.10 (lab firewall, fixtures auth_user_*.json): ``set`` with ``password`` or ``otp_seed`` answers {"result": "saved"} and takes
# ANY text (no check of the seed, no password policy unless the firewall has one); ``addApiKey/<name>`` (POST) answers {"result": "ok", "hostname", "key", "secret"}
# once and the secret is not readable afterwards; an unknown name answers {"result": "failed"}. The value this call sends is given as ``known_secrets`` so that no
# text of an error carries it, and it is never part of a log line (the httpx line has the path only, ``log_filters`` hides the account segment).

async def set_fw_user_password(host: OpnsenseHost, user_uuid: str, name: str, password: str) -> dict:
    """Replace the password of the user. Answers only whether it was saved; the password is in this call only."""
    return _mutation_result(
        await _request(host, "POST", f"/auth/user/set/{quote(user_uuid, safe='')}", json={"user": {"name": name, "password": password}}, known_secrets=(password,)),
        "Passwort setzen", {"saved"}, secrets=(password,))


async def set_fw_user_otp_seed(host: OpnsenseHost, user_uuid: str, name: str, seed: str) -> dict:
    """Write a new OTP seed (Base32) for the user. The seed is in this call only."""
    return _mutation_result(
        await _request(host, "POST", f"/auth/user/set/{quote(user_uuid, safe='')}", json={"user": {"name": name, "otp_seed": seed}}, known_secrets=(seed,)),
        "OTP-Seed setzen", {"saved"}, secrets=(seed,))


async def add_fw_api_key(host: OpnsenseHost, username: str) -> fw_account_wire.ApiKeyOnce:
    """Create an API key for the user. The key and the secret come back ONCE as ``ApiKeyOnce`` (no text of it shows a value); they are not stored anywhere.
    Only a plain refusal (the firewall says ``failed`` and sends no key) is an ``OpnsenseAPIError``. Any other answer that cannot be used (no JSON, an empty body, a shape
    nobody knows, a key or secret of an impossible length) is ``OpnsenseAmbiguousError``: the key MAY have been made on the firewall, nobody has it, and the caller must
    neither give the permission back nor call it refused."""
    resp = await _do_request(host, "POST", f"/auth/user/addApiKey/{quote(username, safe='')}")
    try:
        data = resp.json() if resp.content else None
    except (ValueError, RecursionError):
        data = None
    try:
        return fw_account_wire.parse_new_api_key(data)
    except fw_account_wire.Malformed as exc:
        if isinstance(data, dict) and str(data.get("result", "")).lower() == "failed" and "key" not in data and "secret" not in data:
            raise OpnsenseAPIError(f"API-Schlüssel anlegen von {host.name} nicht bestätigt") from exc          # the firewall answered: no key was made
        raise OpnsenseAmbiguousError(f"API-Schlüssel anlegen von {host.name} nicht bestätigt") from exc


async def del_fw_api_key(host: OpnsenseHost, key_id: str) -> dict:
    """Revoke one API key by the id ``search_fw_api_keys`` gave (the Base64 of the key). OPNsense does not decode the path: ``=`` and ``+`` must go as they are
    (``%3D`` made it answer "not found", live test C 1.47). "not found" is NOT a success: the caller has just seen the key on the firewall."""
    return _mutation_result(await _request(host, "POST", f"/auth/user/delApiKey/{quote(key_id, safe='=+')}"), "API-Schlüssel widerrufen", {"deleted"})
