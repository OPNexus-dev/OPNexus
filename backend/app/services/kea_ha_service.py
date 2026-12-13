"""Reads the Kea high availability settings of a firewall (1.44 Phase 2, P2-09). Read only, configuration only.

OPNsense has no call for the running HA state of Kea (no `status-get`, no heartbeat; `Kea/Api/ServiceController` only inherits start/stop/status),
so OPNexus can read and compare what is configured and nothing else. What it reads:

* `GET /kea/dhcpv4/get`, section `ha`, three fields by name: `enabled`, `this_server_name` (and its display value `%this_server_name`, which is
  the host name of the firewall when the field is empty), plus `general.enabled` (Kea itself is on). The answer is never kept as it is.
* `GET /kea/dhcpv4/searchPeer`, only while HA is switched on: per peer `name`, `role` and the host and port of `url`. The URL is cut down on the spot: no user info, no path,
  no query. The sync password of the OPNsense HA sync is not part of either answer and is never asked for here.

Statuses: "none" = Kea is not installed (404); "unavailable" = it is, but something could not be read (403, error, broken answer) - never shown as
"no HA"; "ok". Nothing is stored or logged.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.models.host import OpnsenseHost
from app.schemas.dhcp import KeaHa, KeaPeer
from app.services import opnsense_client
from app.services.opnsense_client import OpnsenseAPIError
from app.services.text_clean import text_clean

CACHE_SECONDS = 15      # the DHCP page asks three routes for the same reading; one read per firewall in this time
MAX_PEERS = 20          # a hot-standby pair has two; anything beyond this is cut (the check "roles" fails long before)


@dataclass(frozen=True)
class KeaHaRead:
    status: str                         # "none" | "ok" | "unavailable"
    ha: KeaHa | None = None
    kea_enabled: bool | None = None     # `general.enabled`: Kea itself is switched on (None = unknown)


def _flag(value) -> bool:
    return value in ("1", 1, True)


def split_url(url) -> tuple[str, int | None]:
    """(host, port) of a peer URL; ("", None) when it cannot be read. User info, path, query and fragment are dropped."""
    text = text_clean(url, 512)
    if not text or "@" in text:
        # An '@' anywhere means user info (or something that looks like it): the whole URL is unusable, nothing of it is kept.
        return "", None
    try:
        parts = urlsplit(text if "//" in text else "//" + text)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return "", None
    return text_clean(host, 255), port


def _peer(row: dict) -> KeaPeer:
    host, port = split_url(row.get("url"))
    return KeaPeer(name=text_clean(row.get("name"), 128), role=text_clean(row.get("role"), 32).lower(), url_host=host, url_port=port)


def parse(settings, peers) -> KeaHaRead:
    """The Kea HA settings from the two answers (pure). A missing `ha` section is a broken answer ("unavailable")."""
    root = settings.get("dhcpv4") if isinstance(settings, dict) else None
    ha = root.get("ha") if isinstance(root, dict) else None
    if not isinstance(ha, dict):
        return KeaHaRead("unavailable")
    general = root.get("general") if isinstance(root.get("general"), dict) else {}
    rows = [r for r in (peers.get("rows", []) if isinstance(peers, dict) else []) if isinstance(r, dict)]
    explicit = text_clean(ha.get("this_server_name"), 128)
    effective = explicit or text_clean(ha.get("%this_server_name"), 128)
    return KeaHaRead(
        "ok",
        KeaHa(enabled=_flag(ha.get("enabled")), this_server_name_effective=effective, explicit_name=bool(explicit),
              peers=[_peer(r) for r in rows[:MAX_PEERS]]),
        _flag(general.get("enabled")) if "enabled" in general else None)


async def read(host: OpnsenseHost) -> KeaHaRead:
    """The Kea HA settings of one firewall. Never raises: an unreadable part is "unavailable", a missing Kea is "none"."""
    try:
        settings = await opnsense_client.kea_dhcpv4_settings(host)
    except OpnsenseAPIError as exc:
        return KeaHaRead("none" if int(getattr(exc, "status", 0) or 0) == 404 else "unavailable")
    # HA switched off: the peers are of no interest (the stored rows may be left over), and the firewall is not asked for them.
    ha = ((settings.get("dhcpv4") or {}).get("ha") if isinstance(settings, dict) and isinstance(settings.get("dhcpv4"), dict) else None)
    if not isinstance(ha, dict) or not _flag(ha.get("enabled")):
        return parse(settings, None)
    try:
        peers = await opnsense_client.kea_search_peers(host)
    except OpnsenseAPIError:
        return KeaHaRead("unavailable")
    return parse(settings, peers)


_cache: dict[str, tuple[float, KeaHaRead]] = {}


def reset() -> None:
    """Forget the cached readings (tests)."""
    _cache.clear()


async def read_cached(host: OpnsenseHost) -> KeaHaRead:
    """`read`, but a reading of the last CACHE_SECONDS is reused (the overview, the checks and the HA card of one page load ask for the same
    thing). For the routes of the DHCP page only: the cluster comparison and the drift check always read fresh."""
    key = str(host.id)
    hit = _cache.get(key)
    now = time.monotonic()
    if hit is not None and now - hit[0] < CACHE_SECONDS:
        return hit[1]
    result = await read(host)
    _cache[key] = (now, result)
    if len(_cache) > 500:
        for old in sorted(_cache, key=lambda k: _cache[k][0])[:250]:
            _cache.pop(old, None)
    return result
