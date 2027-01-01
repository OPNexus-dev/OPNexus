"""The fleet settings matrix (1.47, A-7): "setting x firewalls", read from the NEWEST STORED config.xml of every firewall.

Nothing is asked of a firewall (no API call, no new right on the firewall, no load): the copies are the ones the nightly backup keeps
(``backup_store``). The answer therefore says "as of the backup of ..." per firewall; a firewall without a copy, or with one that cannot be read, is a
state in the answer ("none", "unreadable"), never an error.

What is read, and from where (``SOURCES``; ``config_sections.is_known`` knows every one of these paths, a test pins that):

* hostname, domain, time zone, language, system DNS servers (+ "allow the DHCP/PPP answer to override them"), NTP servers: ``system/...``
* WebGUI protocol, port, certificate (by its name, found through ``cert/refid`` -> ``cert/descr``): ``system/webgui``; SSH: ``system/ssh``
* firmware type: ``system/firmware/type``
* remote syslog targets ``OPNsense/Syslog/destinations``, tunables ``sysctl/item``, cron jobs ``OPNsense/cron/jobs``, firewall categories (names only)
  ``OPNsense/Firewall/Category/categories``
* users and groups ``system/user``, ``system/group``: NAMES, "disabled" and "has a second factor" only. Personal data (right ``hosts.accounts``).

This is a WHITELIST: the file is parsed (defusedxml, size limit) and only the elements named above are looked at, leaf by leaf. A password hash, an API key
or secret, an SSH key, the one-time-password seed, a mail address, the full name, a comment, a certificate or its key, the firmware subscription: none of
them is ever read into the result, so none can leak through a later change of how the result is shown. (The redacting reader of ``config_sections`` is
not used on purpose: it turns "passwordauth" of the SSH server, which is no secret, into a mark.)

Pure functions plus one loader; no database. API: :func:`extract`, :func:`build_rows`, :func:`load_fleet`.
"""
import asyncio
import uuid
from collections import Counter, OrderedDict
from datetime import timezone

import defusedxml.ElementTree as safe_ET

from app.services import backup_store
from app.services.backup_diff_service import MAX_BYTES

MAX_ITEMS = 500          # rows per kind (tunables, users, ...); more are dropped and the kind is listed in ``truncated``
_MAX_TEXT = 200
_CACHE_SIZE = 256

ACCOUNT_SOURCES = ("system/user", "system/group")
SOURCES = ("system/hostname", "system/domain", "system/timezone", "system/language", "system/dnsserver", "system/dnsallowoverride", "system/timeservers",
           "system/webgui", "system/ssh", "system/firmware", "cert", "sysctl", "OPNsense/Syslog", "OPNsense/cron", "OPNsense/Firewall/Category") + ACCOUNT_SOURCES

AREAS = ("system", "access", "logging", "tunables", "cron", "categories", "accounts")


class Unreadable(ValueError):
    """The stored file is no OPNsense config.xml we can read (empty, too big, not XML, wrong root element)."""


# static rows: key, area, type, note, compare, (the value is found by `_scalars`)
#   note: why the row is display only ("guarded_change": host name, domain, time zone, NTP - no interface for single fields, not changed by OPNexus; "management_path": a change could cut the way OPNexus reaches the firewall)
#   compare False: the value is unique per firewall by nature (the host name), no deviation is shown
_STATIC = (
    ("system.hostname", "system", "text", "guarded_change", False),
    ("system.domain", "system", "text", "guarded_change", True),
    ("system.timezone", "system", "text", "guarded_change", True),
    ("system.language", "system", "text", None, True),
    ("system.dns", "system", "text", None, True),
    ("system.dns_override", "system", "bool", None, True),
    ("system.ntp", "system", "text", "guarded_change", True),
    ("system.firmware_type", "system", "text", None, True),
    ("access.webgui_protocol", "access", "text", "management_path", True),
    ("access.webgui_port", "access", "text", "management_path", True),
    ("access.webgui_cert", "access", "text", "management_path", True),
    ("access.ssh_enabled", "access", "bool", "management_path", True),
    ("access.ssh_port", "access", "text", "management_path", True),
    ("access.ssh_root", "access", "bool", None, True),
    ("access.ssh_password", "access", "bool", None, True),
)
# dynamic rows: kind -> (area, type, is personal)
_KINDS = OrderedDict((
    ("syslog", ("logging", "state", False)),
    ("tunable", ("tunables", "tunable", False)),
    ("cron", ("cron", "text", False)),
    ("category", ("categories", "state", False)),
    ("user", ("accounts", "account", True)),
    ("group", ("accounts", "text", True)),
))


def _text(el, path: str = "") -> str:
    node = el.find(path) if path else el
    return (node.text or "").strip()[:_MAX_TEXT] if node is not None and node.text else ""


def _truthy(value: str) -> bool:
    return value.strip().lower() in ("1", "yes", "on", "true", "enabled")


def _words(values) -> str:
    return ", ".join(w for v in values for w in (v or "").replace(",", " ").split())


def _unique(into: dict, key: str, value: str) -> None:
    key, n = key[:_MAX_TEXT], 1
    candidate = key
    while candidate in into:
        n += 1
        candidate = f"{key} #{n}"
    into[candidate] = value


def _scalars(root) -> dict:
    system = root.find("system")
    if system is None:
        system = root.makeelement("system", {})
    protocol = _text(system, "webgui/protocol")
    certref = _text(system, "webgui/ssl-certref")
    certs = {_text(c, "refid"): _text(c, "descr") for c in root.findall("cert")}       # refid and name only: never the certificate or its key
    ssh = system.find("ssh")
    ssh = ssh if ssh is not None else root.makeelement("ssh", {})
    port = _text(system, "webgui/port") or {"https": "443", "http": "80"}.get(protocol, "")
    return {
        "system.hostname": _text(system, "hostname"), "system.domain": _text(system, "domain"), "system.timezone": _text(system, "timezone"),
        "system.language": _text(system, "language"), "system.dns": _words(_text(e) for e in system.findall("dnsserver")),
        "system.dns_override": "on" if _truthy(_text(system, "dnsallowoverride")) else "off",
        "system.ntp": _words([_text(system, "timeservers")]), "system.firmware_type": _text(system, "firmware/type"),
        "access.webgui_protocol": protocol, "access.webgui_port": port, "access.webgui_cert": (certs.get(certref) or certref) if certref else "",
        "access.ssh_enabled": "on" if _text(ssh, "enabled") == "enabled" else "off", "access.ssh_port": _text(ssh, "port") or "22",
        "access.ssh_root": "on" if _truthy(_text(ssh, "permitrootlogin")) else "off",
        "access.ssh_password": "on" if _truthy(_text(ssh, "passwordauth")) else "off",
    }


def _items(root, cap: int, truncated: set) -> dict:
    out: dict[str, dict] = {"syslog": {}, "tunable": {}, "cron": {}, "category": {}}

    def add(kind: str, key: str, value: str) -> None:
        if not key:
            return
        if len(out[kind]) >= cap:
            truncated.add(kind)
            return
        _unique(out[kind], key, value)

    for el in root.findall("sysctl/item"):
        add("tunable", _text(el, "tunable"), _text(el, "value"))
    for el in root.findall("OPNsense/Syslog/destinations/destination"):
        host, transport = _text(el, "hostname"), _text(el, "transport")
        shown = f"[{host}]" if ":" in host else host
        add("syslog", f"{transport} {shown}:{_text(el, 'port') or '514'}".strip() if host else "", "off" if _text(el, "enabled") == "0" else "on")
    for el in root.findall("OPNsense/cron/jobs/job"):
        command, params = _text(el, "command"), _text(el, "parameters")
        when = " ".join(_text(el, tag) or "*" for tag in ("minutes", "hours", "days", "months", "weekdays"))
        add("cron", f"{command} {params}".strip(), f"{when} ({_text(el, 'who') or 'root'})" + (", disabled" if _text(el, "enabled") == "0" else ""))
    for el in root.findall("OPNsense/Firewall/Category/categories/category"):
        add("category", _text(el, "name"), "on")
    return out


def _accounts(root, cap: int, truncated: set) -> dict:
    users: dict[str, str] = {}
    names_by_uid: dict[str, str] = {}
    for el in root.findall("system/user"):
        name = _text(el, "name")
        if not name:
            continue
        names_by_uid.setdefault(_text(el, "uid"), name)
        if len(users) >= cap:
            truncated.add("user")
            continue
        # only the fact that a seed exists is kept, never the seed (nor the hash, the keys, the mail address, the full name)
        _unique(users, name, ("disabled" if _truthy(_text(el, "disabled")) else "enabled") + ("|2fa" if _text(el, "otp_seed") else ""))
    groups: dict[str, str] = {}
    for el in root.findall("system/group"):
        name = _text(el, "name")
        if not name:
            continue
        if len(groups) >= cap:
            truncated.add("group")
            continue
        uids = [u.strip() for m in el.findall("member") for u in (m.text or "").split(",") if u.strip()]
        _unique(groups, name, ", ".join(sorted((names_by_uid.get(u) or f"#{u}")[:_MAX_TEXT] for u in uids)))
    return {"user": users, "group": groups}


def extract(raw, *, cap: int = MAX_ITEMS) -> dict:
    """``{"values": {key: text}, "items": {kind: {name: value}}, "accounts": {"user": {...}, "group": {...}}, "truncated": [kind, ...]}`` of one config.xml.
    Raises :class:`Unreadable`. See the module text for what is (and is not) looked at."""
    data = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
    if not data.strip() or len(data) > MAX_BYTES:
        raise Unreadable("empty or too large")
    try:
        root = safe_ET.fromstring(data)
    except Exception as exc:  # defusedxml raises several parse / forbidden-entity types
        raise Unreadable(type(exc).__name__) from None
    if root.tag != "opnsense":
        raise Unreadable("not an OPNsense configuration")
    truncated: set = set()
    return {"values": _scalars(root), "items": _items(root, cap, truncated), "accounts": _accounts(root, cap, truncated), "truncated": sorted(truncated)}


# ── the rows ─────────────────────────────────────────────────────────────────────────────────────────────────

def _row(key, area, kind, rtype, note, compare, name, cells: dict, reference):
    row = {"key": key, "area": area, "kind": kind, "type": rtype, "name": name, "note": note, "compare": compare, "cells": cells,
           "differs": False, "baseline": None, "tie": False, "deviating": [], "reference": False}
    if not compare or len(cells) < 2:
        return row
    values = list(cells.values())
    row["differs"] = len(set(values)) > 1
    if not row["differs"]:
        return row
    if reference is not None and reference in cells:
        row["baseline"], row["reference"] = cells[reference], True
    else:
        ranked = Counter(values).most_common()
        if len(ranked) == 1 or ranked[0][1] > ranked[1][1]:
            row["baseline"] = ranked[0][0]
        else:
            row["tie"] = True                                       # nobody is the odd one out: every firewall is marked
    row["deviating"] = [host for host, value in cells.items() if row["tie"] or value != row["baseline"]]
    return row


def build_rows(hosts: dict, *, reference: str | None = None, accounts: bool = False) -> list[dict]:
    """The matrix rows. ``hosts``: ``{host_id: {"state": "ok" | ..., "extract": extract(...)}}`` (only "ok" firewalls take part). ``accounts`` False: every
    row but the personal ones; True: ONLY the user and group rows. ``reference``: the firewall whose values are the baseline ("Sollwert", a hint only; nothing is
    written); without it the baseline is the value most firewalls have (no baseline on a tie)."""
    ok = {host_id: entry["extract"] for host_id, entry in hosts.items() if entry.get("state") == "ok"}
    if reference not in ok:
        reference = None
    rows: list[dict] = []
    if not accounts:
        for key, area, rtype, note, compare in _STATIC:
            rows.append(_row(key, area, "setting", rtype, note, compare, None, {h: x["values"][key] for h, x in ok.items()}, reference))
    for kind, (area, rtype, personal) in _KINDS.items():
        if personal != accounts:
            continue
        names = sorted({n for x in ok.values() for n in (x["accounts"] if personal else x["items"])[kind]}, key=lambda n: (n.casefold(), n))
        for name in names:
            cells = {h: (x["accounts"] if personal else x["items"])[kind].get(name) for h, x in ok.items()}
            rows.append(_row(f"{kind}:{name}", area, kind, rtype, None, True, name, cells, reference))
    return rows


def truncated_kinds(hosts: dict, *, accounts: bool) -> list[str]:
    personal = {"user", "group"}
    return sorted({k for entry in hosts.values() if entry.get("state") == "ok" for k in entry["extract"]["truncated"] if (k in personal) == accounts})


# ── the loader ───────────────────────────────────────────────────────────────────────────────────────────────

_cache: "OrderedDict[tuple, dict]" = OrderedDict()      # (host id, snapshot id) -> extract(); a stored file never changes, so the key is enough


def _load_one(host_id: uuid.UUID) -> dict:
    """Blocking: the newest copy of one firewall. ``{"state": "none" | "unreadable" | "ok", "at": iso time or None, "extract": ...}``."""
    snapshots = backup_store.list_snapshots(host_id)
    if not snapshots:
        return {"state": "none", "at": None}
    newest = snapshots[0]
    at = newest["created_at"].astimezone(timezone.utc).isoformat()
    key = (host_id, newest["id"])
    if key in _cache:
        _cache.move_to_end(key)
        return {"state": "ok", "at": at, "extract": _cache[key]}
    raw = backup_store.read_snapshot(host_id, newest["id"])
    if raw is None:
        return {"state": "unreadable", "at": at}
    try:
        result = extract(raw)
    except Unreadable:
        return {"state": "unreadable", "at": at}
    _cache[key] = result
    while len(_cache) > _CACHE_SIZE:
        _cache.popitem(last=False)
    return {"state": "ok", "at": at, "extract": result}


async def load_fleet(host_ids: list[uuid.UUID], *, parallel: int = 8) -> dict[str, dict]:
    """``{str(host id): {"state", "at", "extract"?}}`` for the given firewalls. Reads local files only (in threads, a few at a time)."""
    gate = asyncio.Semaphore(parallel)

    async def one(host_id: uuid.UUID):
        async with gate:
            return str(host_id), await asyncio.to_thread(_load_one, host_id)

    return dict(await asyncio.gather(*(one(h) for h in host_ids)))


def clear_cache() -> None:
    _cache.clear()
