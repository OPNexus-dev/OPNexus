"""Reads the Kea high availability settings of a firewall (1.44 Phase 2, P2-09). Read only, configuration only.

OPNsense has no call for the running HA state of Kea (no `status-get`, no heartbeat; `Kea/Api/ServiceController` only inherits start/stop/status),
so OPNexus can read and compare what is configured and nothing else. What it reads:

* `GET /kea/dhcpv4/get`, section `ha`, three fields by name: `enabled`, `this_server_name` (and its display value `%this_server_name`, which is
  the host name of the firewall when the field is empty), plus `general.enabled` (Kea itself is on). The answer is never kept as it is.
* `GET /kea/dhcpv4/searchPeer`, only while HA is switched on: per peer `name`, `role` and the host and port of `url`. The URL is cut down on the spot: no user info, no path,
  no query. The sync password of the OPNsense HA sync is not part of either answer and is never asked for here.
  With HA OFF the rows are read only when the caller asks (`stored_peers`, 1.45.1 F-1: the setup assistant must see peers left over from an earlier setup) and
  come back as `ha.stored_peers`, never as `ha.peers`.
* 1.45 (H6) two more reads per node with HA on: `GET /kea/ctrl_agent/get` (`ctrlagent.general`: `enabled`, `http_host`, `http_port`) and `GET /kea/service/status`
  (`{"status": "running" | "stopped" | "disabled" ...}`). A part that cannot be read stays unknown ("" / None): the checks then say "undecided",
  never "no problem".

Statuses: "none" = Kea is not installed (404); "unavailable" = it is, but something could not be read (403, error, broken answer) - never shown as
"no HA"; "ok". Nothing is stored or logged.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.models.host import OpnsenseHost
from app.schemas.dhcp import KeaHa, KeaPeer, KeaStoredPeer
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


def parse_ctrl_agent(answer) -> tuple[str, int | None, bool | None]:
    """(http_host, http_port, enabled) of the Control Agent from `kea/ctrl_agent/get` (pure). Unknown parts: "", None, None."""
    root = answer.get("ctrlagent") if isinstance(answer, dict) else None
    general = root.get("general") if isinstance(root, dict) else None
    if not isinstance(general, dict):
        return "", None, None
    port = general.get("http_port")
    try:
        port = int(str(port).strip())
    except (TypeError, ValueError):
        port = None
    if port is not None and not 0 < port < 65536:
        port = None
    return text_clean(general.get("http_host"), 255), port, (_flag(general.get("enabled")) if "enabled" in general else None)


KEA_STATES = ("running", "stopped", "disabled")


def parse_service_state(answer) -> str:
    """The Kea service state from `kea/service/status` (pure): one of KEA_STATES, or "" for anything else (an unknown word is no state)."""
    word = text_clean(answer.get("status"), 32).lower() if isinstance(answer, dict) else ""
    return word if word in KEA_STATES else ""


def _peer(row: dict) -> KeaPeer:
    host, port = split_url(row.get("url"))
    return KeaPeer(name=text_clean(row.get("name"), 128), role=text_clean(row.get("role"), 32).lower(), url_host=host, url_port=port)


def _stored_peer(row: dict) -> KeaStoredPeer:
    return KeaStoredPeer(**_peer(row).model_dump(), uuid=text_clean(row.get("uuid"), 64))


def parse(settings, peers, stored=None) -> KeaHaRead:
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
              peers=[_peer(r) for r in rows[:MAX_PEERS]], stored_peers=stored),
        _flag(general.get("enabled")) if "enabled" in general else None)


async def _runtime(host: OpnsenseHost) -> dict:
    """The Control Agent and the Kea service state of one node (H6); a part that cannot be read is left out (= unknown). Never raises."""
    out: dict = {}
    try:
        host_, port, enabled = parse_ctrl_agent(await opnsense_client.kea_ctrl_agent_settings(host))
        out.update(ctrl_host=host_, ctrl_port=port, ctrl_enabled=enabled)
    except OpnsenseAPIError:
        pass        # UNCHECKED: a restricted API user may lack the right for this path; the checks that need it are then "undecided"
    try:
        out["kea_state"] = parse_service_state(await opnsense_client.service_status(host, "kea"))
    except OpnsenseAPIError:
        pass
    return out


async def read(host: OpnsenseHost, *, runtime: bool = True, stored_peers: bool = False) -> KeaHaRead:
    """The Kea HA settings of one firewall. Never raises: an unreadable part is "unavailable", a missing Kea is "none". `runtime` False leaves out
    the two reads of the Control Agent and the service state, which are made only with HA on (the drift check needs only the peers). `stored_peers`
    (F-1, 1.45.1): with HA OFF the peer rows left over on the firewall are read as well (one more call) and returned as `ha.stored_peers`, never as `ha.peers`;
    the setup assistant needs them, because a second peer of the same name is refused. An unreadable list is None, not an error."""
    try:
        settings = await opnsense_client.kea_dhcpv4_settings(host)
    except OpnsenseAPIError as exc:
        return KeaHaRead("none" if int(getattr(exc, "status", 0) or 0) == 404 else "unavailable")
    # HA switched off: the peers are of no interest (the stored rows may be left over), and the firewall is not asked for them.
    ha = ((settings.get("dhcpv4") or {}).get("ha") if isinstance(settings, dict) and isinstance(settings.get("dhcpv4"), dict) else None)
    stored = None
    if not isinstance(ha, dict) or not _flag(ha.get("enabled")):
        peers = None
        if stored_peers and isinstance(ha, dict):
            try:
                stored = [_stored_peer(r) for r in [r for r in (await opnsense_client.kea_search_peers(host)).get("rows", []) if isinstance(r, dict)][:MAX_PEERS]]
            except (OpnsenseAPIError, AttributeError):
                stored = None
    else:
        try:
            peers = await opnsense_client.kea_search_peers(host)
        except OpnsenseAPIError:
            return KeaHaRead("unavailable")
    result = parse(settings, peers, stored)
    # Only a node with HA on needs them: with HA off nothing here is checked. The one exception is the caller that asks for the stored peers (the HA card and
    # the setup assistant): the assistant checks that the peer port is not the port of the Control Agent BEFORE HA is on (1.45 rc2, F-C), so it needs it too.
    # (The cluster comparison asks the nodes with HA off as well when their partner has HA on: `with_runtime`.)
    if runtime and result.ha is not None and (result.ha.enabled or stored_peers):
        result = await with_runtime(host, result)
    return result


async def with_runtime(host: OpnsenseHost, read_: KeaHaRead) -> KeaHaRead:
    """`read_` with the Control Agent and the service state of the node added (two reads; an unreadable part stays unknown)."""
    if read_.ha is None:
        return read_
    return KeaHaRead(read_.status, read_.ha.model_copy(update=await _runtime(host)), read_.kea_enabled)


_cache: dict[str, tuple[float, KeaHaRead, bool]] = {}


def reset() -> None:
    """Forget the cached readings (tests)."""
    _cache.clear()


async def read_cached(host: OpnsenseHost, *, stored_peers: bool = False) -> KeaHaRead:
    """`read`, but a reading of the last CACHE_SECONDS is reused (the overview, the checks and the HA card of one page load ask for the same
    thing). For the routes of the DHCP page only: the cluster comparison and the drift check always read fresh. `stored_peers` as in `read`; a reading made
    without them is not reused for a caller that wants them (the reverse is fine)."""
    key = str(host.id)
    hit = _cache.get(key)
    now = time.monotonic()
    # a reading made without the stored peers also serves a caller that wants them, unless HA is off (only then there is something to add)
    if hit is not None and now - hit[0] < CACHE_SECONDS and (hit[2] or not stored_peers or hit[1].ha is None or hit[1].ha.enabled):
        return hit[1]
    result = await read(host, stored_peers=stored_peers)
    _cache[key] = (now, result, stored_peers)
    if len(_cache) > 500:
        for old in sorted(_cache, key=lambda k: _cache[k][0])[:250]:
            _cache.pop(old, None)
    return result
