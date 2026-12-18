"""Who refers to an own DHCP option or a dnsmasq tag (1.44 Phase 2, P2-14).

A Kea option is only used when a subnet or a reservation lists it in its field `option`; a dnsmasq tag is used by options (`tag`, `set_tag`),
boot entries (`tag`), ranges and hosts (`set_tag`). Deleting one that is still referenced leaves the firewall with a dangling reference (its own
validation answers with a bare error, or worse the next apply fails). The change flow therefore asks here first, and the DHCP checks use the
same read for "option without a user".

What the firewall's search rows carry is not the same for every kind (the lab has no row with a reference, fixtures are derived): when a row has
the field, its text is used; when it has not, the object is read on its own (`get`), at most ``CAP`` objects per question. A question that
needed more reads than that, or a read that failed, is answered with ``complete = False``: the caller treats "no user found" as unknown then,
never as "unused".
"""
from __future__ import annotations

import asyncio

from app.models.host import OpnsenseHost
from app.services import opnsense_client
from app.services.network_kinds_core import flatten, memoized
from app.services.opnsense_client import OpnsenseAPIError

CAP = 150              # object reads (not searches) one question may make
CONCURRENCY = 8

# What can refer to a thing: (kind of the user, the fields that hold the reference, the fields that name the user in a message, first non-empty).
USERS: dict[str, tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...]] = {
    "kea_option": (("kea_subnet", ("option",), ("subnet",)), ("kea_reservation", ("option",), ("ip_address", "hostname"))),
    # 1.46 V3a: a destination is used by the relays that name it in `destination` (the firewall's own delete check is SafeDelete: a bare error; said first here)
    "dhcrelay_dest": (("dhcrelay_relay", ("destination",), ("interface",)),),
    "dnsmasq_tag": (("dnsmasq_option", ("tag", "set_tag"), ("description", "option")), ("dnsmasq_boot", ("tag",), ("filename",)),
                    ("dhcp_range", ("set_tag",), ("start_addr",)), ("dhcp_host", ("set_tag",), ("host", "ip"))),
}


def _ids(value) -> set[str]:
    """The uuids a reference field holds: "a,b" as a search row has it, or the select answer {uuid: {selected}} of a single object."""
    if isinstance(value, dict):
        return {k for k, o in value.items() if k and isinstance(o, dict) and o.get("selected") in (1, "1", True)}
    if isinstance(value, str):
        return {part.strip() for part in value.split(",") if part.strip()}
    return set()


def _label(row: dict, names: tuple[str, ...]) -> str:
    for name in names:
        value = row.get(name)
        if isinstance(value, str) and value.strip():
            return value.strip()[:60]
    return str(row.get("uuid", ""))[:8]


class Reads:
    """The reads of ONE question (or of two that belong together, like the two DHCP checks): every search and every object is read once, whoever asks for
    it again gets the first answer, and the object reads are counted against ONE budget (``CAP``), at most ``CONCURRENCY`` at the same time."""

    _FAILED = object()

    def __init__(self, host: OpnsenseHost) -> None:
        self.host = host
        self.left = CAP
        self.gate = asyncio.Semaphore(CONCURRENCY)
        self._searches: dict[str, object] = {}
        self._nodes: dict[tuple[str, str], object] = {}

    async def search(self, kind: str) -> list[dict]:
        """The rows of a search (raises ``OpnsenseAPIError`` again when it failed the first time)."""
        if kind not in self._searches:
            try:
                self._searches[kind] = await opnsense_client.search_network_objects(self.host, kind)
            except OpnsenseAPIError:
                self._searches[kind] = self._FAILED
        got = self._searches[kind]
        if got is self._FAILED:
            raise OpnsenseAPIError("search failed")
        return got       # type: ignore[return-value]

    async def node(self, kind: str, uuid: str) -> dict | None:
        """One object as the firewall holds it; None when it could not be read or the budget is used up (a read that was made before is free)."""
        key = (kind, uuid)
        if key not in self._nodes:
            if self.left <= 0:
                return None
            self.left -= 1
            async with self.gate:
                try:
                    self._nodes[key] = await opnsense_client.get_network_item(self.host, kind, uuid)
                except OpnsenseAPIError:
                    self._nodes[key] = self._FAILED
        got = self._nodes[key]
        return None if got is self._FAILED else got      # type: ignore[return-value]


async def rows_with(host: OpnsenseHost, kind: str, fields: tuple[str, ...], reads: Reads) -> tuple[list[dict], bool]:
    """Every object of ``kind`` as a dict with its search row and, for each of ``fields``, the value: from the row when the row has the field, else from
    the object itself (``get``, counted against the budget of ``reads``). (rows, complete): not complete when the search failed or an object could not
    be read (it is left out of the rows)."""
    try:
        rows = await reads.search(kind)
    except OpnsenseAPIError:
        return [], False

    async def one(row: dict) -> dict | None:
        if all(f in row for f in fields):
            return dict(row)
        node = await reads.node(kind, str(row.get("uuid", "")))
        if node is None:
            return None
        flat = flatten(kind, node)
        return {**row, **{f: flat.get(f, "") for f in fields}}

    got = await asyncio.gather(*(one(row) for row in rows))
    return [g for g in got if g is not None], all(g is not None for g in got)


async def _gather(host: OpnsenseHost, target: str, reads: Reads) -> tuple[dict[str, list[tuple[str, str, str]]], bool]:
    """({id of the thing that is referred to: [(kind, uuid, label) of each object that refers to it]}, complete): the one read behind ``collect``,
    ``users_of`` and ``user_keys``."""
    refs: dict[str, list[tuple[str, str, str]]] = {}
    complete = True
    for kind, fields, names in USERS[target]:
        rows, ok = await rows_with(host, kind, fields, reads)
        complete = complete and ok
        for row in rows:
            user = (kind, str(row.get("uuid", "")), _label(row, names))
            for f in fields:
                for ident in _ids(row.get(f)):
                    if user not in refs.setdefault(ident, []):
                        refs[ident].append(user)
    return refs, complete


def _names(users: list[tuple[str, str, str]]) -> list[str]:
    names: list[str] = []
    for _kind, _uuid, label in users:
        if label not in names:
            names.append(label)
    return names


async def collect(host: OpnsenseHost, target: str, reads: Reads | None = None) -> tuple[dict[str, list[str]], bool]:
    """({uuid of the thing that is referred to: [names of the objects that refer to it]}, complete) for ``target`` ("kea_option" or "dnsmasq_tag").
    Not complete: a search or an object read failed, or more than ``CAP`` objects had to be read one by one."""
    refs, complete = await _gather(host, target, reads or Reads(host))
    return {ident: _names(users) for ident, users in refs.items()}, complete


@memoized
async def _scan(host: OpnsenseHost, target: str) -> tuple[dict[str, list[tuple[str, str, str]]], bool]:
    """The read of ONE question about ``target`` for a whole plan: the delete rows of a batch (and the undo check before them) ask about several
    options, and every one of them is answered from this single read, not from one read of its own."""
    return await _gather(host, target, Reads(host))


@memoized
async def users_of(host: OpnsenseHost, target: str, uuid: str) -> tuple[list[str], bool]:
    """(names of the objects that refer to this option or tag, complete). With ``complete`` False an empty list means "not found", not "none"."""
    refs, complete = await _scan(host, target)
    return _names(refs.get(uuid, [])), complete


@memoized
async def user_keys(host: OpnsenseHost, target: str, uuid: str) -> tuple[frozenset[tuple[str, str]], bool]:
    """((kind, uuid) of every object that refers to this option or tag, complete). The same read as ``users_of``, but the users are named by id, so a
    caller that deletes some of them in the same change can tell which ones are left (a batch deletes the subnet before the option the subnet lists)."""
    refs, complete = await _scan(host, target)
    return frozenset((kind, uuid_) for kind, uuid_, _label in refs.get(uuid, [])), complete
