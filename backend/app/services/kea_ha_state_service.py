"""The running state of the Kea HA pair of one firewall, read from the Kea log (1.45 K4, gate G1 passed in the lab package L-K0).

OPNsense has no call for the HA state of Kea (no `status-get`, no heartbeat). The one place where it is written down is the Kea log:
`POST /diagnostics/log/core/kea` with the search phrase `HA_` returns every state change (`HA_STATE_TRANSITION`), restart, failed heartbeat and
"communication interrupted" of the HA hook (live, 26.7.10; fixtures kea_log_ha_states_primary / _standby). Right needed: `page-diagnostics-logs-kea` only.

What this module does with it, and what it never does:

* ONE read, a large row count, no paging (live: paging repeats a row; the search phrase is a plain substring, no regular expression). The lines are
  filtered here, locally, and reduced to a handful of normalised facts: the state of the node and of its partner (a word out of a fixed list), the
  time of the last change, whether the partner is cut off and since when, whether the node answers DHCP, and the last few changes.
* **The raw lines are never stored, never logged and never returned.** The log also carries per-client lines (`HA_COMMUNICATION_INTERRUPTED_CLIENT4*`
  and the like) with the MAC address, the client id and the transaction id of a device. They are thrown away before anything else is looked at, in
  three independent layers (a line that talks about a client or holds a MAC address; an identifier that is not on the short list below; a strict
  pattern per identifier that takes out the enumerated state words and nothing else). What is kept in the cache is the normalised answer only.
* No line, or a line that does not match = "unknown", never "healthy". An unreadable log (error, 403) is "unavailable" / "forbidden", never a state.
* The state is the LAST `HA_STATE_TRANSITION` of this node (a quiet pair writes nothing); a `HA_SERVICE_STARTED` after it means "waiting" (restart).
* The partner state is what the node saw AT ITS LAST CHANGE (`partner state is Z` is written only then). The partner changes on its own without this node
  logging it, so the value can be old; the card says so and the cluster row shows the other node's own state next to it.
* `HA_CONFIGURATION_FAILED` (the hook did not come up, e.g. no peer configuration for the name) newer than the last `HA_INIT_OK` /
  `HA_CONFIGURATION_SUCCESSFUL` and than any state change: `config_failed` is set and the state stays "unknown". Only that it happened is kept.
* The time of a line is the clock of the firewall, without a zone (live: UTC in the lab). Durations are computed between two lines of the log, so
  the clock of this server and its offset to the firewall never enter.

UNCHECKED: that Kea keeps repeating `HA_COMMUNICATION_INTERRUPTED` / `HA_HEARTBEAT_COMMUNICATIONS_FAILED` for hours of a real outage (live: for at least
a minute and a half, about every 21 s) and how far back the log rotation reaches; the ~10 s silence of a primary when its standby comes back is not in
the log and is not shown here.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import datetime

from app.schemas.kea_ha_state import KeaHaState, KeaHaStateEvent
from app.services import opnsense_client
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError

ROW_COUNT = 2000            # rows asked for in the one call (the answer holds roughly 40 lines per Kea restart, a prod log filled 500 rows in a day); the live maximum is 9999
MAX_ROWS = ROW_COUNT        # rows looked at, however many the firewall sends
CACHE_SECONDS = 30
MAX_RECENT = 10             # changes listed in the answer
MAX_LINE = 2000

STATES = {"WAITING": "waiting", "SYNCING": "syncing", "READY": "ready", "HOT-STANDBY": "hot-standby", "PARTNER-DOWN": "partner-down"}

# The identifiers (layer two) that are looked at at all. Everything else, above all `HA_*_CLIENT4*`, is dropped.
KNOWN = frozenset({
    "HA_STATE_TRANSITION", "HA_SERVICE_STARTED", "HA_LOCAL_DHCP_ENABLE", "HA_LOCAL_DHCP_DISABLE",
    "HA_COMMUNICATION_INTERRUPTED", "HA_HEARTBEAT_COMMUNICATIONS_FAILED", "HA_DEINIT_OK",
    "HA_CONFIGURATION_FAILED", "HA_CONFIGURATION_SUCCESSFUL", "HA_INIT_OK",      # the three marks of "did the hook come up": only their kind is kept
})
_IDENT = re.compile(r"\bHA_[A-Z0-9_]+")
_MAC = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
_WORD = r"[A-Z-]{1,32}"
_NAME = r"[^\s:]{1,128}"
_NAME_Q = r"[^\s:']{1,128}"
# Layer three: one strict pattern per identifier, applied to what follows the identifier. Only the named groups are ever read.
_PATTERNS = {
    "HA_STATE_TRANSITION": re.compile(rf"^\s+(?P<name>{_NAME}):\s+server transitions from (?P<a>{_WORD}) to (?P<b>{_WORD}) state, partner state is (?P<p>{_WORD})\s*$"),
    "HA_SERVICE_STARTED": re.compile(rf"^\s+(?P<name>{_NAME}):\s+started high availability service"),
    "HA_LOCAL_DHCP_ENABLE": re.compile(rf"^\s+local DHCP service is enabled while the (?P<name>{_NAME}) is in the {_WORD} state\s*$"),
    "HA_LOCAL_DHCP_DISABLE": re.compile(rf"^\s+local DHCP service is disabled while the (?P<name>{_NAME}) is in the {_WORD} state\s*$"),
    "HA_COMMUNICATION_INTERRUPTED": re.compile(rf"^\s+(?P<name>{_NAME}):\s+communication with {_NAME} is interrupted\s*$"),
    "HA_HEARTBEAT_COMMUNICATIONS_FAILED": re.compile(rf"^\s+(?P<name>{_NAME}):\s+failed to send heartbeat"),
    "HA_DEINIT_OK": re.compile(r"^\s+unloading High Availability hooks library"),
    # Kept: only that it happened (and, if the line names it, the node). The reason after the colon is never read or stored.
    "HA_CONFIGURATION_FAILED": re.compile(rf"^\s+failed to configure High Availability hooks library:\s+(?:no peer configuration specified for the '(?P<name>{_NAME_Q})'|[^']{{0,200}})\s*$"),
    "HA_CONFIGURATION_SUCCESSFUL": re.compile(r"^\s+HA hook library has been successfully configured\s*$"),
    "HA_INIT_OK": re.compile(r"^\s+loading High Availability hooks library successful\s*$"),
}
_KINDS = {
    "HA_STATE_TRANSITION": "transition", "HA_SERVICE_STARTED": "started", "HA_LOCAL_DHCP_ENABLE": "dhcp_on", "HA_LOCAL_DHCP_DISABLE": "dhcp_off",
    "HA_COMMUNICATION_INTERRUPTED": "interrupted", "HA_HEARTBEAT_COMMUNICATIONS_FAILED": "heartbeat_failed", "HA_DEINIT_OK": "deinit",
    "HA_CONFIGURATION_FAILED": "config_failed", "HA_CONFIGURATION_SUCCESSFUL": "config_ok", "HA_INIT_OK": "config_ok",
}


@dataclass(frozen=True)
class _Event:
    """What is kept of one log line: when, what kind, the name of the node it speaks of, and the state words. No text of the line."""
    at: datetime
    kind: str
    name: str | None = None
    from_state: str | None = None
    to_state: str | None = None
    partner: str | None = None


def _is_client_line(line: str) -> bool:
    """Layer one: a line that talks about a client, or holds anything shaped like a MAC address, is no state line. Dropped before anything else."""
    lowered = line.lower()
    return "client" in lowered or "hwtype" in lowered or _MAC.search(line) is not None


def _ident(line: str) -> tuple[str, int] | None:
    """Layer two: the HA identifier of the line and where it ends, if it is one of KNOWN (the whole word: `HA_X_CLIENT4` is not `HA_X`)."""
    found = _IDENT.search(line)
    return (found.group(0), found.end()) if found and found.group(0) in KNOWN else None


def _stamp(value) -> datetime | None:
    if not isinstance(value, str) or not _STAMP.fullmatch(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


_LOGGER = re.compile(r"\[(kea-[a-z0-9-]+)\.")


def _of_process(row: dict, line: str, process: str) -> bool:
    """1.46 V0 (F-1): is the row written by `process` (`kea-dhcp4`)? The log of the shared `kea` service also holds the lines of `kea-dhcp6` (a DHCPv6 HA
    pair has its own HA hook and writes the same identifiers), and those must not move the DHCPv4 card. The row names its process (`process_name`);
    a row without it falls back to the logger tag in the line (`[kea-dhcp6.ha-hooks...]`); a row with neither is kept, as before."""
    name = row.get("process_name")
    if isinstance(name, str) and name.strip():
        return name.strip() == process
    tag = _LOGGER.search(line)
    return tag is None or tag.group(1) == process


def _event(row, process: str = "kea-dhcp4") -> _Event | None:
    """The kept facts of one row of the log answer, or None for a row that is no state line. Never raises, keeps nothing of the text."""
    if not isinstance(row, dict):
        return None
    line, stamp = row.get("line"), _stamp(row.get("timestamp"))
    if not isinstance(line, str) or stamp is None or len(line) > MAX_LINE or _is_client_line(line) or not _of_process(row, line, process):
        return None
    known = _ident(line)
    if known is None:
        return None
    ident, end = known
    found = _PATTERNS[ident].match(line[end:])
    if found is None:
        return None
    groups = found.groupdict()
    kind = _KINDS[ident]
    if kind == "transition":
        return _Event(stamp, kind, groups["name"], groups["a"], groups["b"], groups["p"])
    return _Event(stamp, kind, groups.get("name"))


def _word(word: str | None) -> str:
    return STATES.get(word or "", "unknown")


def _partner(word: str | None) -> str:
    return "undefined" if word == "UNDEFINED" else _word(word)


def _iso(at: datetime) -> str:
    return at.isoformat(timespec="seconds")


def normalise(answer, *, own_name: str = "", process: str = "kea-dhcp4") -> KeaHaState:
    """The normalised state from the answer of the Kea log (pure). `own_name`: the name this node uses in the pair (lines of another name are
    ignored: a node that was started with the name of its partner writes lines for it). `process`: only the lines of this Kea daemon count (1.46 V0,
    F-1: `kea-dhcp4`, so a DHCPv6 HA pair does not move the DHCPv4 card; the DHCPv6 card of a later release passes `kea-dhcp6`).
    Not a log answer = "unavailable"."""
    rows = answer.get("rows") if isinstance(answer, dict) else None
    if not isinstance(rows, list):
        return KeaHaState(status="unavailable")
    total = answer.get("total")
    own = own_name.strip().casefold()
    events = [e for e in (_event(r, process) for r in rows[:MAX_ROWS]) if e is not None and not (own and e.name and e.name.casefold() != own)]
    events.sort(key=lambda e: e.at, reverse=True)            # newest first; equal times keep the order of the answer (newest first, live)
    truncated = len(rows) >= ROW_COUNT or (isinstance(total, int) and not isinstance(total, bool) and total > len(rows))
    out = KeaHaState(status="ok", truncated=truncated)
    changes = [e for e in events if e.kind in ("transition", "started")]
    # The hook did not come up: the newest of the configuration marks is a failure and no state change came after it. Then no state is claimed,
    # whatever older lines said.
    mark = next((i for i, e in enumerate(events) if e.kind in ("config_failed", "config_ok")), None)
    if mark is not None and events[mark].kind == "config_failed" and not any(e.kind in ("transition", "started") for e in events[:mark]):
        out.config_failed = True
    if changes and not out.config_failed:
        last = changes[0]
        out.state = "waiting" if last.kind == "started" else _word(last.to_state)
        out.partner_state = "unknown" if last.kind == "started" else _partner(last.partner)
        out.changed_at = _iso(last.at)
    out.recent = [KeaHaStateEvent(at=_iso(e.at), kind="restart" if e.kind == "started" else "transition", from_state=_word(e.from_state) if e.kind == "transition" else None,
                                  to_state="waiting" if e.kind == "started" else _word(e.to_state), partner_state=None if e.kind == "started" else _partner(e.partner))
                  for e in changes[:MAX_RECENT]]
    dhcp = next((e for e in events if e.kind in ("dhcp_on", "dhcp_off")), None)
    if dhcp is not None:
        out.local_dhcp = "on" if dhcp.kind == "dhcp_on" else "off"
    # The unbroken run of failed contacts at the head of the log: failed heartbeats, "interrupted", a change to a partner that is "undefined".
    # The run ends at the first line that says the partner answered (a change with a known partner state), a restart or an unload of the hook.
    run: list[_Event] = []
    for e in events:
        if e.kind in ("dhcp_on", "dhcp_off"):
            continue
        if e.kind in ("interrupted", "heartbeat_failed") or (e.kind == "transition" and e.partner == "UNDEFINED"):
            run.append(e)
            continue
        break
    # A single timed-out heartbeat is noise; Kea itself calls it "interrupted" after a few. Two failures in a row, or any "interrupted", count.
    if run and (len(run) >= 2 or any(e.kind != "heartbeat_failed" for e in run)):
        first, last = min(e.at for e in run), max(e.at for e in run)
        out.partner_interrupted = True
        out.interrupted_since = _iso(first)
        out.interrupted_seconds = int((last - first).total_seconds())
    return out


def apply_service(state: KeaHaState, service: str) -> KeaHaState:
    """`state` with the Kea service of the firewall taken into account: a Kea that is stopped or switched off holds no state, whatever the log
    last said (a stale "hot-standby" must not look healthy). The other facts are kept."""
    update: dict = {"service": service if service in ("running", "stopped", "disabled") else ""}
    if service in ("stopped", "disabled"):
        update.update(state="unknown", partner_state="unknown", partner_interrupted=False, interrupted_since=None, interrupted_seconds=None, local_dhcp="off")
    return state.model_copy(update=update)


async def read(host, *, own_name: str = "") -> KeaHaState:
    """Read the log of one firewall once and normalise it. Never raises. Nothing of the answer is kept or logged: only the result of `normalise`."""
    try:
        answer = await opnsense_client.kea_log_ha(host, row_count=ROW_COUNT)
    except OpnsenseForbiddenError:
        return KeaHaState(status="forbidden")
    except OpnsenseAPIError:
        return KeaHaState(status="unavailable")
    return normalise(answer, own_name=own_name)


_cache: dict[tuple[str, str], tuple[float, KeaHaState]] = {}


def reset() -> None:
    """Forget the cached states (tests)."""
    _cache.clear()


async def read_cached(host, *, own_name: str = "") -> KeaHaState:
    """`read`, but a state of the last CACHE_SECONDS is reused (the card, the cluster row and the alarm ask for the same thing). Errors are cached too,
    so a firewall that refuses the log is not asked again and again."""
    key = (str(host.id), own_name.strip().casefold())
    hit = _cache.get(key)
    now = time.monotonic()
    if hit is not None and now - hit[0] < CACHE_SECONDS:
        return hit[1].model_copy()
    state = await read(host, own_name=own_name)
    _cache[key] = (now, state)
    if len(_cache) > 500:
        for old in sorted(_cache, key=lambda k: _cache[k][0])[:250]:
            _cache.pop(old, None)
    return state.model_copy()


async def observe(host, ha) -> KeaHaState:
    """The state of a node whose HA settings (`KeaHa`, switched on) were read: the log state of the name the node uses, with its Kea service state
    applied. For the route and the alarm."""
    state = await read_cached(host, own_name=ha.this_server_name_effective)
    return apply_service(state, ha.kea_state).model_copy(update={"ha_enabled": True})
