"""Taking a DNS/DHCP change back from the change history (1.44 Phase 2, P2-21).

This module WRITES NOTHING, neither to the firewall nor to the history. It reads one entry of the history (a single change or a batch), works out
the counter-change from what that entry stored (``before`` and ``after`` of the objects, never from the client), and checks the live firewall:
the object must still hold what the original change left. If somebody changed it since, the answer is a refusal with the reason (``409
NETWORK_UNDO_REFUSED``), never a guess. What comes back is the list of changes to send through the NORMAL routes (single preview/execute or the
batch preview/execute), so the counter-change is previewed, confirmed, approved and written like any change, and leaves its own history entry.

What counts as "still holds what the change left":
  add  -> the object exists and every field the change set still has that value         (counter-change: delete it)
  set  -> every field the change CHANGED still has the value the change gave it         (counter-change: set those fields back)
          Fields the change did not touch are not looked at: the counter-change does not write them.
  del  -> the object is still gone                                                      (counter-change: add it again with its old values)
Further refusals, all decided from the history and one read of the firewall: an entry that a later finished entry already took back (a delete would
be added twice: the re-added object has a new uuid), a later entry of the same object that touched one of the fields (a value that went from B to A to
B looks untouched), an object that would now duplicate another one (same natural key), a subnet that reservations still use, an own option or tag
that something still refers to, a field that names an object that is gone (``parent_gone``), a batch whose rows are not all in the history. Offered are
``UNDO_KINDS``: the eight kinds a batch may carry (the only ones a batch row may be), the other DNS/DHCP objects one change at a time, and the three settings
objects (no uuid, only "set": the old values are set back, the guards of the normal route apply to that counter-change). The kinds that wire the network
keep their own care and are refused as ``wrong_kind``. Values that the history holds masked (a secret) make the entry not undoable; no value ever goes into
an error.
"""
import asyncio
import re
import uuid as uuid_mod

from fastapi import HTTPException
from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.audit import AuditEvent
from app.models.host import OpnsenseHost
from app.services import dhcp_leases, dhcp_option_refs, network_change_service as ncs, network_kinds_dhcp, opnsense_client
from app.services.network_batch_service import BATCH_KINDS, LIST_REF_FIELDS, PLAIN_ID_FIELDS, REF_FIELDS
from app.services.network_kinds_core import SECRET_FIELDS, SINGLETON_KINDS, read_memo

UNDOABLE_STATUS = ("applied", "unverified")
# The kinds a SINGLE change can be taken back for: the eight a batch may carry, the objects P2-14/16/17 added (host aliases, access lists, dnsmasq domain
# overrides, own DHCP options, boot entries and tags) and the three settings objects (no uuid, only "set": the old values are set back). A batch row
# is always one of the eight. Every other kind (interfaces, VLANs, ...) wires the network and stays refused as ``wrong_kind``.
OBJECT_ONLY_KINDS = frozenset({"dns_host_alias", "dns_acl", "dnsmasq_domain", "kea_option", "dnsmasq_option", "dnsmasq_boot", "dnsmasq_tag", "kea_peer",
                               "dhcrelay_relay", "dhcrelay_dest",
                               "kea_subnet_ddns",       # 1.46 V2a: only a change that did not send the TSIG secret (the history masks it: ``secret``)
                               "tunable", "syslog_destination"})      # 1.47 B-5: the two system kinds; the protection rules of the normal route apply to the counter-change
UNDO_KINDS = BATCH_KINDS | OBJECT_ONLY_KINDS | SINGLETON_KINDS
# What identifies an object besides its uuid, per kind: (fields, fields that may be empty). Two objects of a kind that agree on all fields of one of
# these keys are duplicates of each other. A MAC address field is a list: one shared address is enough.
NATURAL_KEYS: dict[str, list[tuple[tuple[str, ...], frozenset[str]]]] = {
    "dns_host": [(("hostname", "domain", "rr"), frozenset())],
    "dns_forward": [(("domain", "server", "port"), frozenset({"domain", "port"}))],
    "dns_dot": [(("domain", "server", "port"), frozenset({"domain", "port"}))],
    "dhcp_host": [(("hwaddr",), frozenset()), (("host", "domain", "ip"), frozenset({"domain"}))],
    "dhcp_range": [(("interface", "start_addr", "end_addr"), frozenset())],
    "kea_subnet": [(("subnet",), frozenset())],
    "kea_reservation": [(("subnet", "hw_address"), frozenset()), (("subnet", "ip_address"), frozenset())],
    "dns_host_alias": [(("host", "hostname", "domain"), frozenset({"domain"}))],
    "dns_acl": [(("name",), frozenset())],
    "dnsmasq_domain": [(("domain", "ip", "port"), frozenset({"port"}))],
    "kea_option": [(("description",), frozenset())],          # the description is the key of an own option (network_kinds_dhcp.UNIQUE_FIELDS)
    "dnsmasq_tag": [(("tag",), frozenset())],
    "kea_peer": [(("name",), frozenset()), (("url",), frozenset())],       # name and url are each unique (network_kinds_dhcp.UNIQUE_FIELDS; 1.45 K1)
    "dhcrelay_dest": [(("name",), frozenset())],                            # 1.46 V3a: the name of a destination is unique (the model's UniqueConstraint)
    "dhcrelay_relay": [(("interface", "destination"), frozenset())],        # the same destination twice on one interface would be the same relay twice
    # RV30: an own DHCP option and a boot entry had no key: taking a delete back twice made a real duplicate (the firewall accepts both)
    "dnsmasq_option": [(("type", "option", "option6", "interface", "tag"), frozenset({"option", "option6", "interface", "tag"}))],
    "dnsmasq_boot": [(("interface", "tag", "filename"), frozenset({"interface", "tag"}))],
    "tunable": [(("tunable",), frozenset())],                               # 1.47 B-5: one own row per name (the built-in row of the same name is not looked at, see ``_listings``)
    "syslog_destination": [(("transport", "hostname", "port"), frozenset({"port"}))],      # the same target twice only sends every line twice (syslog_guard)
}
# (kind, field) -> kind of the object whose uuid(s) the field holds (a comma separated list for the options of a subnet). A counter-change that
# writes such a field must not name an object that is gone (``parent_gone``); an id this same undo adds again is fine ($ref or its old uuid).
REFERENCES = {
    ("dns_host_alias", "host"): "dns_host", ("dnsmasq_option", "tag"): "dnsmasq_tag", ("dnsmasq_option", "set_tag"): "dnsmasq_tag",
    ("dnsmasq_boot", "tag"): "dnsmasq_tag", ("kea_subnet", "option"): "kea_option", ("kea_reservation", "option"): "kea_option",
    ("kea_reservation", "subnet"): "kea_subnet",
    ("dhcrelay_relay", "destination"): "dhcrelay_dest", ("dhcrelay_relay", "carp_depend_on"): "vip",      # 1.46 V3a
}
USED_BY_OTHERS = ("kea_option", "dnsmasq_tag", "dhcrelay_dest")                 # a delete of these asks who still refers to them (``dhcp_option_refs``)
MAC_FIELDS = frozenset({"hwaddr", "hw_address"})
MASKED = "(gesetzt)"                 # what the history keeps instead of a secret (network_change_service._public)
MAX_ROWS = 100                       # as many as a batch may carry
READ_PARALLEL = 5
CHECK_INTERVAL = 5                   # seconds between two checks of one firewall for a batch (it reads one object per row)
_ID_FIELD_LIMIT = 200                # characters of the field list in an answer
_UUID = re.compile(r"^[A-Za-z0-9_.:-]{1,64}\Z")       # what the item route accepts: the id goes into a URL path of the firewall


def refuse(reason: str, row: int | None = None, **extra) -> HTTPException:
    params = {"reason": reason, **extra}
    if row is not None:
        params["row"] = row
    return api_error(409, ErrorCode.NETWORK_UNDO_REFUSED, **params)


def _plain(value) -> bool:
    return isinstance(value, dict) and all(isinstance(k, str) and isinstance(v, (str, int)) and not isinstance(v, bool) for k, v in value.items())


def _text(values: dict) -> dict[str, str]:
    return {k: str(v) for k, v in values.items()}


def _spec(kind: str, action: str, uuid: str | None, details: dict, row: int | None = None) -> dict:
    """What one stored change says: its kind, action, object and values. Anything that is not exactly that makes the entry not undoable."""
    if kind not in UNDO_KINDS or action not in ("add", "set", "del") or (kind in SINGLETON_KINDS and action != "set"):
        raise refuse("wrong_kind", row)
    before, after = details.get("before"), details.get("after")
    if action == "add":
        before = {}
    if not _plain(before) or (action != "del" and not _plain(after)):
        raise refuse("no_data", row)
    before, after = _text(before), _text(after or {})
    if MASKED in before.values() or MASKED in after.values() or any(k in SECRET_FIELDS.get(kind, set()) for k in {*before, *after}):
        raise refuse("secret", row)
    if kind in SINGLETON_KINDS:
        uuid = None                      # one settings object per firewall: the history names none
    elif not isinstance(uuid, str) or not _UUID.match(uuid):
        raise refuse("no_object", row)
    return {"kind": kind, "action": action, "uuid": uuid, "before": before, "after": after}


def _changed(spec: dict) -> list[str]:
    """The fields a set really changed (the request may have carried values the object already had)."""
    return sorted(k for k, v in spec["after"].items() if spec["before"].get(k, "") != v)


def _differs(kind: str, live: dict[str, str], wanted: dict[str, str], fields) -> list[str]:
    return [k for k in fields if not ncs._same_value(kind, k, wanted.get(k, ""), live.get(k, ""))]       # a list field: same entries in any order


def _fields_text(fields: list[str]) -> str:
    return ", ".join(fields)[:_ID_FIELD_LIMIT]


def _decide(spec: dict, live: dict[str, str] | None, row: int | None) -> dict:
    """The counter-change of one stored change, or the refusal. ``live`` is the object as the firewall holds it now, None when it is gone."""
    kind, action, uuid = spec["kind"], spec["action"], spec["uuid"]
    if action == "del":
        if live is not None:
            raise refuse("exists", row)
        fields = {k: v for k, v in spec["before"].items() if v != ""}
        if not fields:
            raise refuse("no_data", row)
        return {"kind": kind, "action": "add", "uuid": None, "fields": fields, "old_uuid": uuid}
    if live is None:
        raise refuse("gone", row)
    if action == "add":
        wrong = _differs(kind, live, spec["after"], sorted(spec["after"]))
        if wrong:
            raise refuse("changed_since", row, fields=_fields_text(wrong))
        return {"kind": kind, "action": "del", "uuid": uuid, "fields": {}, "old_uuid": None, "live": live}
    changed = _changed(spec)
    if not changed:
        raise refuse("no_data", row)
    wrong = _differs(kind, live, spec["after"], changed)
    if wrong:
        if not _differs(kind, live, spec["before"], changed):
            raise refuse("already_undone", row)
        raise refuse("changed_since", row, fields=_fields_text(wrong))
    return {"kind": kind, "action": "set", "uuid": uuid, "fields": {k: spec["before"].get(k, "") for k in changed}, "old_uuid": None, "live": live}


# ── duplicates and references (read of the firewall's lists) ───────────────────────────────────────────────────────────────────

def _norm(value) -> str:
    return str(value or "").strip().lower()


def _same(field: str, a, b) -> bool:
    if field in MAC_FIELDS:
        left, right = ({m.strip() for m in _norm(v).split(",") if m.strip()} for v in (a, b))
        return bool(left & right)
    return _norm(a) == _norm(b)


def _duplicate(kind: str, wanted: dict, rows: list[dict], own: str | None, touched: set[str] | None) -> bool:
    """True when another object of the kind holds the same natural key as ``wanted``. With ``touched`` only the keys that contain one of those fields
    are looked at (a key that did not change cannot be the reason an undo makes a duplicate)."""
    for fields, optional in NATURAL_KEYS.get(kind, []):
        if touched is not None and not touched & set(fields):
            continue
        if any(not _norm(wanted.get(f)) for f in fields if f not in optional) or str(wanted.get(fields[0], "")).startswith("$ref:"):
            continue
        for row in rows:
            if own is not None and str(row.get("uuid")) == own:
                continue
            if all(_same(f, wanted.get(f), row.get(f)) for f in fields):
                return True
    return False


async def _listings(host: OpnsenseHost, kinds: set[str]) -> dict[str, list[dict]]:
    kinds = sorted(kinds)
    lists = await asyncio.gather(*(opnsense_client.search_network_objects(host, k) for k in kinds))
    # A tunable: only the firewall's OWN rows count (a UUID id); the list also holds the built-in row of every name, which an own row overrides (1.47 B-5).
    return {k: [r for r in rows if "-" in str(r.get("uuid") or "")] if k == "tunable" else rows for k, rows in zip(kinds, lists)}


def _kinds_to_list(items: list[dict]) -> set[str]:
    kinds: set[str] = set()
    for item in items:
        if item["action"] == "add" and NATURAL_KEYS.get(item["kind"]):
            kinds.add(item["kind"])
        elif item["action"] == "set" and any(set(f) & set(item["fields"]) for f, _o in NATURAL_KEYS.get(item["kind"], [])):
            kinds.add(item["kind"])
        elif item["action"] == "del" and item["kind"] == "kea_subnet":
            kinds.add("kea_reservation")
        if item["action"] in ("add", "set"):
            kinds.update(target for (kind, field), target in REFERENCES.items() if kind == item["kind"] and field in item["fields"])
    return kinds


def _check_references(row: int | None, item: dict, listings: dict[str, list[dict]], coming_back: set[str]) -> None:
    """A field of the counter-change that names another object (the host override of an alias, the tag of an option, the options of a subnet) must name
    one that exists on the firewall now or that this same undo adds again. Only the field's name goes into the refusal."""
    for (kind, field), target in REFERENCES.items():
        value = item["fields"].get(field)
        if kind != item["kind"] or not value:
            continue
        known = {str(r.get("uuid")) for r in listings.get(target, [])} | coming_back
        if any(part not in known for part in (p.strip() for p in value.split(",")) if part and not part.startswith("$ref:")):
            raise refuse("parent_gone", row, fields=field)
        if (kind, field) in PLAIN_ID_FIELDS and any(part in coming_back for part in (p.strip() for p in value.split(",")) if part):
            raise refuse("parent_gone", row, fields=field)      # the option comes back under a NEW uuid and a reservation cannot name a row ("$ref:") (P2-20 review M-3)


def _check_lists(entries: list[tuple[int | None, dict]], listings: dict[str, list[dict]]) -> None:
    """The counter-changes against what else is on the firewall now: a re-added or re-set object must not duplicate another one (``exists`` /
    ``value_taken``), a subnet that is deleted must not be in use (``referenced``) by a reservation this undo does not delete as well."""
    deleting = {i["uuid"] for _r, i in entries if i["action"] == "del"}
    coming_back = {i["old_uuid"] for _r, i in entries if i["action"] == "add" and i.get("old_uuid")}
    for row, item in entries:
        kind = item["kind"]
        if item["action"] in ("add", "set"):
            _check_references(row, item, listings, coming_back)
        if item["action"] == "add" and _duplicate(kind, item["fields"], listings.get(kind, []), None, None):
            raise refuse("exists", row)
        if item["action"] == "set":
            merged = {**item["live"], **item["fields"]}
            if _duplicate(kind, merged, listings.get(kind, []), item["uuid"], set(item["fields"])):
                raise refuse("value_taken", row)
        if item["action"] == "del" and kind == "kea_subnet":
            if any(str(r.get("subnet")) == item["uuid"] and str(r.get("uuid")) not in deleting for r in listings.get("kea_reservation", [])):
                raise refuse("referenced", row)



async def _live(host: OpnsenseHost, kind: str, uuid: str | None) -> dict[str, str] | None:
    try:
        if kind in SINGLETON_KINDS:       # the settings object is always there; its values as a change reads them (``ncs.preview``)
            return network_kinds_dhcp.normalize(kind, await ncs.item(host, kind, ""))
        return await ncs.item(host, kind, uuid)
    except HTTPException as exc:
        if exc.status_code == 404:
            return None
        raise


async def _read_all(host: OpnsenseHost, specs: list[dict]) -> list[dict[str, str] | None]:
    gate = asyncio.Semaphore(READ_PARALLEL)

    async def one(spec: dict):
        async with gate:
            return await _live(host, spec["kind"], spec["uuid"])
    return list(await asyncio.gather(*(one(s) for s in specs)))


def _order(items: list[dict]) -> list[dict]:
    """The counter-changes in the order they must run, with references between them. The history is walked backwards, so what was added last is
    deleted first. A reservation that comes back with the subnet it belonged to (both were deleted), or that is set back to a subnet that was
    deleted later in the batch, cannot name the subnet's new uuid: the subnet is added first and the reservation points at its row ("$ref:<row>",
    as a batch writes it)."""
    # The settings rows of a batch are the LAST rows (``validate_request``): the counter-batch of a batch that ended with a settings row would start with it. It goes
    # last, whatever the history order was (1.45 K2); the guards of the peers know the end state of the batch (``kea_ha_guard.read``, ``ahead``).
    ordered = [i for i in items if i["kind"] not in SINGLETON_KINDS] + [i for i in items if i["kind"] in SINGLETON_KINDS]

    def at(item: dict) -> int:
        return next(n for n, other in enumerate(ordered) if other is item)

    def parts(kind: str, field: str, item: dict) -> list[str]:
        """The ids a reference field of a counter-change holds: a list field (the options of a subnet) part by part, any other as one value."""
        value = item["fields"].get(field)
        if not isinstance(value, str):
            return []
        return [p.strip() for p in value.split(",") if p.strip()] if (kind, field) in LIST_REF_FIELDS else [value]

    def readded_of(target: str) -> dict[str, dict]:
        return {i["old_uuid"]: i for i in ordered if i["kind"] == target and i["action"] == "add" and i["old_uuid"]}

    def pointing(kind: str, field: str, readded: dict) -> list[dict]:
        return [i for i in ordered if i["kind"] == kind and i["action"] in ("add", "set") and any(p in readded for p in parts(kind, field, i))]

    # Move first, for every pair of kinds, until nothing moves (an object that moves up may itself point to one that has to move up as well); the
    # "$ref:<row>" numbers are written after that, when the rows no longer change place.
    for _round in range(len(ordered) + 1):
        moved = False
        for (kind, field), target in REF_FIELDS.items():
            readded = readded_of(target)
            for item in pointing(kind, field, readded):
                for part in parts(kind, field, item):
                    if part in readded and at(readded[part]) > at(item):
                        thing = readded[part]
                        ordered.remove(thing)
                        ordered.insert(at(item), thing)
                        moved = True
        if not moved:
            break
    for (kind, field), target in REF_FIELDS.items():
        readded = readded_of(target)
        for item in pointing(kind, field, readded):
            item["fields"][field] = ",".join(f"$ref:{at(readded[p])}" if p in readded else p for p in parts(kind, field, item))
    return ordered


def _public(item: dict) -> dict:
    return {"kind": item["kind"], "action": item["action"], "uuid": item["uuid"], "fields": item["fields"]}


async def _batch_rows(db: AsyncSession, host: OpnsenseHost, batch_id: str) -> list[AuditEvent]:
    rows = (await db.scalars(select(AuditEvent).where(
        AuditEvent.kind == "network", AuditEvent.host_id == str(host.id), AuditEvent.details["batch_id"].as_string() == batch_id)
        .order_by(AuditEvent.created_at, AuditEvent.id))).all()
    last: dict[int, AuditEvent] = {}
    for event in rows:                       # append-only: several steps per row, the newest one is where it ended
        index = (event.details or {}).get("index")
        if isinstance(index, int) and not isinstance(index, bool):
            last[index] = event
    return [last[i] for i in sorted(last)]


# ── history: undone before? changed again? ───────────────────────────────────────────────────────────────────────────────────

async def undone_by(db: AsyncSession, host: OpnsenseHost, event_id) -> bool:
    """True when a later finished entry took this one back (it carries ``undo_of`` = this entry). An undo that was itself taken back does not count:
    its change is in effect again."""
    marked = AuditEvent.details["undo_of"].as_string()
    ids = [str(i) for i in (await db.scalars(select(AuditEvent.id).where(
        AuditEvent.host_id == str(host.id), marked == str(event_id), AuditEvent.status.in_(UNDOABLE_STATUS),
        AuditEvent.kind.in_(("network", "network_batch"))))).all()]
    if not ids:
        return False
    redone = {r for r in (await db.scalars(select(marked).where(
        AuditEvent.host_id == str(host.id), marked.in_(ids), AuditEvent.status.in_(UNDOABLE_STATUS), AuditEvent.kind.in_(("network", "network_batch"))))).all()}
    return bool(set(ids) - redone)


async def undone_at(db: AsyncSession, events: list[dict]) -> dict[str, object]:
    """``{event id: when}`` for the finished entries among ``events`` (audit rows as dicts) that a later finished entry took back (RV33: the history marks them, the Undo button
    goes away). Same rule as ``undone_by``: an undo that was itself taken back does not count. One query for the markers, one for their own markers."""
    ids = [str(e["id"]) for e in events if e.get("kind") in ("network", "network_batch") and e.get("status") in UNDOABLE_STATUS]
    if not ids:
        return {}
    marked = AuditEvent.details["undo_of"].as_string()
    undoers = (await db.execute(select(AuditEvent.id, AuditEvent.created_at, marked.label("target")).where(
        marked.in_(ids), AuditEvent.status.in_(UNDOABLE_STATUS), AuditEvent.kind.in_(("network", "network_batch"))))).all()
    if not undoers:
        return {}
    redone = {r for r in (await db.scalars(select(marked).where(
        marked.in_([str(u.id) for u in undoers]), AuditEvent.status.in_(UNDOABLE_STATUS), AuditEvent.kind.in_(("network", "network_batch"))))).all()}
    out: dict[str, object] = {}
    for u in undoers:
        if str(u.id) in redone:
            continue
        if u.target not in out or u.created_at > out[u.target]:
            out[u.target] = u.created_at
    return out


def _counter_of(spec: dict) -> dict:
    """What taking back one stored change means, from the history alone (no firewall read): the same item ``_decide`` returns when the live object still holds
    what the change left (its ``live`` key left out). ``tests/test_network_undo.py`` holds the two together."""
    kind, action, uuid = spec["kind"], spec["action"], spec["uuid"]
    if action == "del":
        return {"kind": kind, "action": "add", "uuid": None, "fields": {k: v for k, v in spec["before"].items() if v != ""}, "old_uuid": uuid}
    if action == "add":
        return {"kind": kind, "action": "del", "uuid": uuid, "fields": {}, "old_uuid": None}
    return {"kind": kind, "action": "set", "uuid": uuid, "fields": {k: spec["before"].get(k, "") for k in _changed(spec)}, "old_uuid": None}


async def expected_counter(db: AsyncSession, host: OpnsenseHost, event: AuditEvent) -> list[dict]:
    """The items that take back ``event`` (a single change or a batch), from the history only. The order and the ``$ref:`` rows are those of the plan."""
    if event.kind == "network_batch":
        if not event.entity_id:
            raise refuse("no_data")
        entries = await _batch_entries(db, host, event, event.entity_id)
        return [_public(i) for i in _order([_counter_of(spec) for _r, _e, spec in entries])]
    details = event.details if isinstance(event.details, dict) else {}
    if details.get("batch_id"):
        raise refuse("part_of_batch")
    kind, _, action = event.action.partition(".")
    return [_public(_counter_of(_spec(kind, action, details.get("result_uuid") if action == "add" else event.entity_id, details)))]


def _is_the_counter_change(kind: str, expected: dict, given: dict, *, extras: bool) -> bool:
    """Whether one item of the request is the expected counter-change: the same kind, action and object, and the same fields with the same values
    (a list field in any order). ``extras``: a re-created object may carry more fields than the history held (the dialog sends the form's defaults)."""
    if given.get("kind") != expected["kind"] or given.get("action") != expected["action"]:
        return False
    if kind not in SINGLETON_KINDS and (given.get("uuid") or None) != expected["uuid"]:
        return False
    if expected["action"] == "del":
        return True
    wanted, sent = expected["fields"], {str(k): str(v) for k, v in (given.get("fields") or {}).items()}
    if not extras and set(sent) != set(wanted):
        return False
    return all(k in sent and ncs._same_value(kind, k, v, sent[k]) for k, v in wanted.items())


async def check_marker(db: AsyncSession, host: OpnsenseHost, undo_of: str | None, *, change: dict | None = None, items: list[dict] | None = None) -> None:
    """The ``undo_of`` of an execute: it must name a finished entry of THIS firewall that no later entry has taken back (a second tab, a second
    click): 422 ``bad_marker`` / 409 ``already_undone``. And what is executed must BE the counter-change of that entry (kind, action, object, fields and
    values; for a batch every row, in order): 422 ``marker_mismatch`` otherwise, so an edited form or a hand-made request cannot mark an entry as taken
    back that is not. ``change`` = the single change (kind, action, uuid, fields), ``items`` = the rows of the batch. Nothing is trusted from the client
    but the id and what is compared."""
    if undo_of is None:
        return
    try:
        event = await db.get(AuditEvent, uuid_mod.UUID(str(undo_of)))
    except ValueError:
        event = None
    if event is None or event.host_id != str(host.id) or event.kind not in ("network", "network_batch") or event.status not in UNDOABLE_STATUS:
        raise api_error(422, ErrorCode.NETWORK_UNDO_REFUSED, reason="bad_marker")
    if await undone_by(db, host, event.id):
        raise refuse("already_undone")
    try:
        expected = await expected_counter(db, host, event)
    except HTTPException:
        raise api_error(422, ErrorCode.NETWORK_UNDO_REFUSED, reason="bad_marker") from None      # an entry that could not be taken back has no counter-change to carry the marker
    if event.kind == "network_batch":
        match = items is not None and len(items) == len(expected) and all(
            _is_the_counter_change(want["kind"], want, got, extras=False) for want, got in zip(expected, items))
    else:
        match = change is not None and len(expected) == 1 and _is_the_counter_change(expected[0]["kind"], expected[0], change, extras=expected[0]["action"] == "add")
    if not match:
        raise api_error(422, ErrorCode.NETWORK_UNDO_REFUSED, reason="marker_mismatch")


async def _touched_again(db: AsyncSession, host: OpnsenseHost, entries: list[tuple[int | None, AuditEvent, dict]]) -> None:
    """A newer finished entry for the same object that touched one of the fields this undo would write or check: the value may look as the change
    left it only because it went away and came back (B to A to B). One query, no firewall read."""
    uuids = {spec["uuid"] for _r, _e, spec in entries if spec["action"] != "del" and spec["uuid"]}
    settings = {f"{spec['kind']}.set" for _r, _e, spec in entries if spec["kind"] in SINGLETON_KINDS}        # a settings object has no uuid: its entries have the action
    if not uuids and not settings:
        return
    later = (await db.scalars(select(AuditEvent).where(
        AuditEvent.kind == "network", AuditEvent.host_id == str(host.id), AuditEvent.status.in_(UNDOABLE_STATUS),
        or_(AuditEvent.entity_id.in_(uuids), and_(AuditEvent.entity_id.is_(None), AuditEvent.action.in_(settings)))))).all()
    for row, event, spec in entries:
        if spec["action"] == "del":
            continue
        mine = set(spec["after"]) if spec["action"] == "add" else set(_changed(spec))
        for other in later:
            if other.entity_id != spec["uuid"] or other.id == event.id or other.correlation_id == event.correlation_id or other.created_at <= event.created_at:
                continue
            details = other.details if isinstance(other.details, dict) else {}
            after = details.get("after")
            touched = mine if other.action.endswith(".del") or not isinstance(after, dict) else mine & set(after)
            if touched:
                raise refuse("changed_since", row, fields=_fields_text(sorted(touched)))


def _lossy(entries: list[tuple[int | None, AuditEvent, dict]]) -> bool:
    """Only what the history recorded: the warning "alias names were deleted with this host override" (single change) or the risk "a delete cannot be
    brought back completely" (batch row). Nothing recorded, nothing claimed."""
    for _row, event, spec in entries:
        if spec["action"] != "del":
            continue
        details = event.details or {}
        if "dns_host_aliases_deleted" in (details.get("warnings") or []) or "batch_del_not_restorable" in (details.get("risks") or []):
            return True
    return False


async def _check_users(host: OpnsenseHost, decided: list[tuple[int | None, dict]]) -> None:
    """A delete of an own DHCP option or a dnsmasq tag while a subnet, reservation, option or boot entry still refers to it: refused here, with the
    row, before the dialog (the preview would block it as well). A user that an EARLIER row of this same undo deletes does not count (the batch removes it
    first: a migration's way back is reservation, subnet, option; ``decided`` is in that order, ``_order`` moves only adds). A question that could not be answered completely refuses nothing: the preview asks again."""
    gone: set[tuple[str, str]] = set()                 # what this undo deletes in the rows before: its own counter-batch removes those users first
    for row, item in decided:
        if item["action"] == "del" and item["kind"] in USED_BY_OTHERS:
            users, _complete = await dhcp_option_refs.user_keys(host, item["kind"], item["uuid"])
            if users - gone:
                raise refuse("referenced", row)
        if item["action"] == "del":
            gone.add((item["kind"], item["uuid"]))


async def _build(db: AsyncSession, host: OpnsenseHost, event: AuditEvent, entries: list[tuple[int | None, AuditEvent, dict]]) -> list[dict]:
    if await undone_by(db, host, event.id):
        raise refuse("already_undone")
    await _touched_again(db, host, entries)
    live = await _read_all(host, [spec for _r, _e, spec in entries])
    decided = [(row, _decide(spec, state, row)) for (row, _e, spec), state in zip(entries, live)]
    kinds = _kinds_to_list([item for _r, item in decided])
    if kinds:
        _check_lists(decided, await _listings(host, kinds))
    with read_memo():                 # one read of the users of the own options for every option row of this undo (L-3)
        await _check_users(host, decided)
    return _order([item for _r, item in decided])


async def plan(db: AsyncSession, host: OpnsenseHost, event_id: uuid_mod.UUID, *, account: str | None = None) -> dict:
    """The counter-change of one history entry (a single DNS/DHCP change, or a batch through its batch entry), or a refusal. Reads, never writes."""
    event = await db.get(AuditEvent, event_id)
    if event is None or event.host_id != str(host.id):
        raise api_error(404, ErrorCode.NETWORK_UNDO_ENTRY_NOT_FOUND)
    if event.status not in UNDOABLE_STATUS:
        raise refuse("not_applied")
    details = event.details if isinstance(event.details, dict) else {}
    if event.kind == "network_batch":
        return await _plan_batch(db, host, event)
    if event.kind != "network":
        raise refuse("wrong_kind")
    if details.get("batch_id"):
        raise refuse("part_of_batch")
    wait = dhcp_leases.claim(host.id, "undo_plan", CHECK_INTERVAL, account=account)      # one read of the object (and its lists) per call: not in a loop (G4 fix)
    if wait:
        raise api_error(429, ErrorCode.NETWORK_BATCH_THROTTLED, wait=wait)
    kind, _, action = event.action.partition(".")
    uuid = details.get("result_uuid") if action == "add" else event.entity_id
    entry = (None, event, _spec(kind, action, uuid, details))
    items = await _build(db, host, event, [entry])
    return {"source": "single", "event_id": str(event.id), "host_id": str(host.id), "host_name": host.name, "created_at": event.created_at,
            "label": "", "items": [_public(i) for i in items], "lossy": _lossy([entry])}


async def _batch_entries(db: AsyncSession, host: OpnsenseHost, event: AuditEvent, batch_id: str) -> list[tuple[int | None, AuditEvent, dict]]:
    """The rows of a batch entry as the specs of what each one did, the last row first (the way back). Refuses an entry that cannot be taken back."""
    events = await _batch_rows(db, host, batch_id)
    if not events:
        raise refuse("no_data")
    if len(events) > MAX_ROWS:
        raise refuse("too_many")
    writes = (event.details or {}).get("writes")
    if not isinstance(writes, int) or isinstance(writes, bool) or writes != len(events):
        raise refuse("no_data")        # a row of the batch is missing in the history (or the entry does not say how many there were): half an undo is worse than none
    entries = []
    for entry in reversed(events):
        row = entry.details["index"]
        if entry.status not in UNDOABLE_STATUS:
            raise refuse("not_applied", row)
        kind, _, action = entry.action.partition(".")
        if kind not in BATCH_KINDS:
            raise refuse("wrong_kind", row)        # a batch carries only these; a hand-written row of another kind is not guessed at
        spec = _spec(kind, action, entry.entity_id, entry.details, row)
        if action == "set" and not _changed(spec):
            continue                    # a row that changed nothing has nothing to take back (the client side skips it the same way)
        entries.append((row, entry, spec))
    return entries


async def _plan_batch(db: AsyncSession, host: OpnsenseHost, event: AuditEvent) -> dict:
    batch_id = event.entity_id
    if not batch_id:
        raise refuse("no_data")
    wait = dhcp_leases.claim(host.id, "undo_check", CHECK_INTERVAL)
    if wait:
        raise api_error(429, ErrorCode.NETWORK_BATCH_THROTTLED, wait=wait)
    entries = await _batch_entries(db, host, event, batch_id)
    if not entries:
        raise refuse("no_data")
    items = await _build(db, host, event, entries)
    return {"source": "batch", "event_id": str(event.id), "host_id": str(host.id), "host_name": host.name, "created_at": event.created_at,
            "label": (event.entity_name or "")[:80], "items": [_public(i) for i in items], "lossy": _lossy(entries)}
