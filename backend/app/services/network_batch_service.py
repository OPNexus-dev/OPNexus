"""Batch change of DNS/DHCP objects of ONE firewall: preview, execute, compensation (1.44 Phase 2, P2-06).

One preview of up to 100 rows, one approval, one backup, the rows written in order, and one apply per service at the end. All or nothing is
settled BEFORE the first write (a block, a row error or an unconfirmed risk anywhere refuses the whole batch); a write that fails afterwards is
taken back row by row in reverse order and nothing is applied (the running configuration stays as it was). What can and cannot be promised
at each step is written next to it; the binding design is the P2-06 design review (docs/PLAN-1.44-PHASE2-DNS-DHCP.md P5, §6, §11).

  preview   plans every row against the firewall (as a single change would be, with the reads that do not depend on the row made once), checks
            what the rows do to each other, and returns one token over the whole batch.
  execute   holds the global policy lock for the whole batch (restore, service restart and the auto-revert sweeper wait; the price is a
            short budget), plans again with fresh reads, compares the token, saves ONE backup, writes, applies, reads every row back.

Time limits (the approval executor waits 600 s for an approved call, the lock is global): writes stop at WRITE_DEADLINE, taking back at
COMPENSATION_DEADLINE after the failure, reading back at VERIFY_DEADLINE; applying is at most 3 reconfigure and 3 status calls.
"""
import asyncio
import hashlib
import ipaddress
import json
import logging
import re
import time
import uuid as uuid_mod
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import SessionLocal
from app.errors import ErrorCode, api_error
from app.models.audit import AuditEvent
from app.models.host import OpnsenseHost
from app.schemas.network import NetKeaSubnet
from app.schemas.network_batch import BATCH_BODY_LIMIT, BATCH_MAX_ITEMS, NetworkBatchExecute, NetworkBatchRequest
from app.services import isc_migration, kea_ha_guard, kea_settings_guard
from app.services import audit_service, backup_store, dhcp_leases, dhcp_option_refs, dhcp_service, ha_sync_service, network_change_service as ncs, network_kinds_dhcp, network_service, opnsense_client
from app.services.host_maintenance_service import ensure_no_maintenance
from app.services.network_kinds_core import explode, flatten, memoized, read_memo, risk
from app.services.opnsense_client import NETWORK_ITEM_APIS, OpnsenseAmbiguousError, OpnsenseAPIError
from app.services.text_clean import has_hidden

# The kinds a batch may carry: an explicit opt-in, never derived from the tables of the single change (a kind added there later - ACL, blocklists -
# has order or service semantics a batch has not been built for). A later package adds its kind HERE on purpose.
# P2-20: `kea_option` (the own options a migration creates before the subnet that lists them; plain objects, no secret, reconfigure Kea).
# 1.45 K2: `kea_peer` (the two peers of the high availability, written before the switch that turns it on) and the three settings objects.
BATCH_TABLE_KINDS = frozenset({"dns_host", "dns_forward", "dns_dot", "dhcp_host", "dhcp_range", "kea_subnet", "kea_reservation", "kea_option", "kea_peer"})
# 1.45 K2: a settings object (ONE per firewall: no uuid, only "set") is a row of a batch, the LAST rows (after every table row: it may turn on what the table rows
# made), at most one per kind, and no row refers to it. Every guard of the single change (`kea_blocked_by_isc`, the HA rules, the ISC check) judges the row itself.
BATCH_SETTINGS_KINDS = frozenset({"kea_settings", "kea_ctrl_agent", "unbound_settings", "dnsmasq_settings"})
BATCH_KINDS = BATCH_TABLE_KINDS | BATCH_SETTINGS_KINDS
# (kind, field) -> kind of the object the field points to. Only these pairs are ever resolved from "$ref:<row>"; in any other field the text is literal.
REF_FIELDS = {("kea_reservation", "subnet"): "kea_subnet", ("kea_subnet", "option"): "kea_option"}
# The fields among them that hold SEVERAL ids (comma separated, as the firewall's multi select is sent): each part is an id or a "$ref:<row>" (P2-20).
LIST_REF_FIELDS = frozenset({("kea_subnet", "option")})
# Fields that name an object of the batch's kinds by its id without ever being a "$ref:<row>" (the options of a reservation, a list too): a batch must not
# delete the object in one row and name it in another (``ref_deleted``, any order), and a compensation that brings the object back under a new uuid rewrites
# the field part by part (``_remap``) (P2-20 review M-1, M-3).
PLAIN_ID_FIELDS = frozenset({("kea_reservation", "option")})
REF = re.compile(r"^\$ref:(0|[1-9][0-9]{0,2})\Z")

# service by the reconfigure path of the kind; the order is the order of applying
SERVICE_OF_PATH = {"/unbound/service/reconfigure": "unbound", "/dnsmasq/service/reconfigure": "dnsmasq", "/kea/service/reconfigure": "kea"}
SERVICE_ORDER = ("unbound", "dnsmasq", "kea")
HA_ITEM = {"unbound": ha_sync_service.UNBOUND, "dnsmasq": ha_sync_service.DNSMASQ, "kea": ha_sync_service.KEA}

WRITE_DEADLINE = 150          # seconds: no further write is started after this
COMPENSATION_DEADLINE = 120   # seconds from the failure: no further step of taking back is started after this
VERIFY_DEADLINE = 60          # seconds for reading back
BUDGET_S = 270                # worst case at the default 10 s firewall timeout: 150 s of writes + 3 applies + 3 status calls + 60 s of reading back
VERIFY_PARALLEL = 4
INTERRUPTED_AFTER = 2 * BUDGET_S      # a batch that "started" this long ago without an end was interrupted (process gone)
UNFINISHED_DAYS = 7
TERMINAL = ("applied", "unverified", "rolled_back", "partial", "apply_uncertain", "aborted", "interrupted", "saved")
SAVED_PENDING_S = 3600        # a batch that was saved (``defer_apply``) and is not applied this long after is "unfinished": the next apply of that service by anyone puts it live
BAD_ENDS = ("partial", "apply_uncertain", "interrupted")
_clock = time.monotonic       # tests replace it
log = logging.getLogger(__name__)

PLAN_DEADLINE = 60            # seconds for the fresh planning at execute (nothing is written yet: a slow firewall ends the batch before it starts)
# A preview reads a lot from the firewall (about 130 requests for 100 rows): one per firewall every PREVIEW_INTERVAL seconds, and no more than
# PREVIEW_PARALLEL at the same time in this process. Both answer 429 NETWORK_BATCH_THROTTLED (the interface shows the seconds to wait). The
# approval workflow (asking, showing) reads through the same gate.
PREVIEW_INTERVAL = 5
PREVIEW_PARALLEL = 2
_previews = asyncio.Semaphore(PREVIEW_PARALLEL)
DISPLAY_CACHE_S = 30          # a preview made for showing (modal, approval request, its detail) is shown again for this long
DISPLAY_CACHE_MAX = 16
_display_cache: dict[tuple[str, str], tuple[float, dict]] = {}
_wall_clock = time.monotonic
_epoch = time.time                 # the clock of `planned_at` (a migration plan); a test replaces it
PLAN_CLOCK_SKEW_S = 60             # a plan from the future by more than this is refused (a client with a wrong clock)
MISMATCH_INTERVAL = 5         # a wrong token costs a fresh plan of the whole batch under the global lock: one such attempt per firewall in this time
_mismatch_at: dict[str, float] = {}
UUID_PATTERN = re.compile(r"^[0-9a-fA-F-]{36}\Z")      # what an AuditEvent.entity_id (String(36)) can hold; the firewall's own ids are UUIDs

for _kind in BATCH_KINDS:
    assert not ncs.SECRET_FIELDS.get(_kind), f"{_kind} has secret fields: not batchable"
    assert not ncs.SENSITIVE_FIELDS.get(_kind), f"{_kind} has sensitive fields: not batchable"
    assert SERVICE_OF_PATH.get(NETWORK_ITEM_APIS[_kind]["reconfigure"]), f"{_kind}: reconfigure is none of the three service paths"


def service_of(kind: str) -> str:
    return SERVICE_OF_PATH[NETWORK_ITEM_APIS[kind]["reconfigure"]]


def _invalid(reason: str, index: int | None = None, **extra) -> HTTPException:
    params: dict = {"reason": reason, **extra}
    if index is not None:
        params["index"] = index
    return api_error(422, ErrorCode.NETWORK_BATCH_INVALID, **params)


def body_size(request: NetworkBatchRequest) -> int:
    """Characters of the batch as it would be stored in an approval request (items, source, label), measured as the approval code measures."""
    data = {"items": [i.model_dump() for i in request.items], "source": request.source, "label": request.label}
    return len(json.dumps(data, default=str))


def _parts(kind: str, field: str, value: str) -> list[str]:
    """The ids a reference field holds: one value, or for a list field the comma separated parts (blank ones dropped)."""
    if (kind, field) in LIST_REF_FIELDS or (kind, field) in PLAIN_ID_FIELDS:
        return [p.strip() for p in value.split(",") if p.strip()]
    return [value]


def refs_of(kind: str, fields: dict) -> list[tuple[str, int]]:
    """Every (field, row) of the "$ref:<row>" a row carries, in the order they appear; [] for none. The syntax is checked by ``validate_request``."""
    found: list[tuple[str, int]] = []
    for (ref_kind, field) in REF_FIELDS:
        value = fields.get(field)
        if kind == ref_kind and isinstance(value, str):
            found += [(field, int(part[5:])) for part in _parts(kind, field, value) if REF.match(part)]
    return found


def ref_of(kind: str, fields: dict) -> tuple[str, int] | None:
    """(field, row) of the first "$ref:<row>" a row carries in a field that can hold one; None for none."""
    found = refs_of(kind, fields)
    return found[0] if found else None


def validate_request(request: NetworkBatchRequest, *, plan_age: bool = True) -> None:
    """The checks that need no read from the firewall: the same answer on every retry (422 NETWORK_BATCH_INVALID with the row and the reason)."""
    items = request.items
    if not items:
        raise _invalid("empty")
    if request.source == "migration":
        # the plan is made from the ISC configuration as read at that moment (P2-20): a plan that is older is planned again, also when an approval is used later
        if request.planned_at is None:
            raise _invalid("plan_time_missing")
        age = int(_epoch()) - request.planned_at
        if age < -PLAN_CLOCK_SKEW_S:
            raise _invalid("plan_time_future")
        # A call that comes with an approval claim is the replay of a batch that was approved: the person who decided had longer than 5 minutes, and the
        # claim is bound to the fingerprint of the batch (rows, risks, state of the firewall), which turns a changed firewall into "approval stale". The age of
        # the plan is checked when the approval is REQUESTED (no claim yet) and at every preview/execute without one.
        if plan_age and age > isc_migration.ISC_MAX_AGE_S and not (audit_service.context.get() or {}).get("approval_claim"):
            raise _invalid("plan_stale", age=age, limit=isc_migration.ISC_MAX_AGE_S)
    if len(items) > BATCH_MAX_ITEMS:
        raise _invalid("too_many", limit=BATCH_MAX_ITEMS)
    if body_size(request) > BATCH_BODY_LIMIT:
        raise _invalid("too_large", limit=BATCH_BODY_LIMIT)
    if request.defer_apply:
        # Saving without applying is meant for the Kea rows of the HA assistant (the copy to the partner goes between): another service would keep rows that
        # a later apply of it, by anyone, puts live. Nothing else is deferred.
        for i, item in enumerate(items):
            if item.kind in BATCH_KINDS and service_of(item.kind) != "kea":
                raise _invalid("defer_kea_only", i, kind=item.kind[:40])
    seen: dict[str, int] = {}
    deleted: dict[str, int] = {}              # what the rows before the current one delete (a subnet that a reservation row points to later)
    # Every OWN OPTION a row deletes, wherever the row stands: a row that names it (add or set, before the delete or after) leaves the firewall with a
    # dangling id, and the lift of the option guard (``_release_option_blocks``) would let the delete of an option through (P2-20 review M-1).
    deleted_options: dict[str, int] = {}
    for i, item in enumerate(items):
        if item.action == "del" and item.uuid and item.kind == "kea_option":
            deleted_options.setdefault(item.uuid, i)
    settings_at: dict[str, int] = {}        # 1.45 K2: the row of each settings object (at most one) ...
    for i, item in enumerate(items):
        if item.kind not in BATCH_KINDS:
            raise _invalid("kind_not_allowed", i, kind=item.kind[:40])
        if item.kind in BATCH_SETTINGS_KINDS:
            # ONE object per firewall: no uuid, only "set", once, after the last table row, and no reference in it ("$ref:<row>" is resolved in the two
            # reference fields of the table kinds only: in a settings row it would be sent as it stands).
            if item.action != "set":
                raise _invalid("settings_action", i, kind=item.kind)
            if item.uuid:
                raise _invalid("settings_uuid", i)
            if item.kind in settings_at:
                raise _invalid("settings_twice", i, other=settings_at[item.kind], kind=item.kind)
            settings_at[item.kind] = i
            for name, value in item.fields.items():
                if isinstance(value, str) and value.lstrip().startswith("$"):
                    raise _invalid("settings_ref", i, field=str(name)[:40])
        elif settings_at:
            raise _invalid("settings_not_last", i, other=min(settings_at.values()))      # ... and nothing but settings rows follows the first one
        elif item.action == "add" and item.uuid is not None:
            raise _invalid("uuid_on_add", i)
        elif item.action != "add" and not item.uuid:
            raise _invalid("uuid_missing", i)
        for name, value in item.fields.items():
            if has_hidden(value, allow="\n" if (item.kind, name) in ncs.MULTILINE_FIELDS else ""):      # a name that looks like another one (bidi override, zero-width), a line break in a table; the pools of a Kea subnet are one per line
                raise _invalid("bad_characters", i, field=str(name)[:40])
        if item.uuid:
            # The uuid alone: dns_forward and dns_dot are two kinds of ONE node, so two rows with the same uuid are two changes of one object.
            if item.uuid in seen:
                raise _invalid("duplicate_target", i, other=seen[item.uuid])
            seen[item.uuid] = i
        for (ref_kind, field), target_kind in REF_FIELDS.items():
            value = item.fields.get(field) if item.kind == ref_kind else None
            if not isinstance(value, str):
                continue
            named: set[str] = set()
            for part in _parts(item.kind, field, value):
                if part.lstrip().startswith("$"):
                    if item.action == "del":
                        raise _invalid("ref_field", i, field=field)
                    match = REF.fullmatch(part)
                    if not match or part in named:        # a second "$ref:<row>" for the same row in one list says nothing new: refused as a syntax error
                        raise _invalid("ref_syntax", i, field=field)
                    named.add(part)
                    target = int(match.group(1))
                    if target >= i:
                        raise _invalid("ref_forward", i, field=field, target=target)       # itself and later rows: backward only, so there is no cycle
                    if items[target].action != "add":
                        raise _invalid("ref_not_add", i, field=field, target=target)
                    if items[target].kind != target_kind:
                        raise _invalid("ref_kind", i, field=field, target=target)
                elif (part in deleted or part in deleted_options) and item.action != "del":
                    raise _invalid("ref_deleted", i, field=field, target=deleted.get(part, deleted_options.get(part)))
        for (ref_kind, field) in PLAIN_ID_FIELDS:
            value = item.fields.get(field) if item.kind == ref_kind else None
            if isinstance(value, str) and item.action != "del":
                for part in _parts(item.kind, field, value):
                    if part in deleted_options:
                        raise _invalid("ref_deleted", i, field=field, target=deleted_options[part])
        if item.action == "del" and item.uuid and item.kind in REF_FIELDS.values():
            deleted[item.uuid] = i


# ── Preview ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _codes(entries: list[dict]) -> list[str]:
    return sorted({e["code"] for e in entries})


def _group(per_row: list[tuple[int | None, dict]]) -> list[dict]:
    """{code, params of the first, rows} per code, in the order the codes first appear."""
    groups: dict[str, dict] = {}
    for index, entry in per_row:
        group = groups.setdefault(entry["code"], {"code": entry["code"], "params": entry.get("params") or {}, "rows": []})
        if index is not None and index not in group["rows"]:
            group["rows"].append(index)
    return list(groups.values())


def _error_of(exc: HTTPException) -> dict:
    detail = exc.detail if isinstance(exc.detail, dict) else {}
    return {"code": str(detail.get("code") or f"HTTP_{exc.status_code}"), "params": detail.get("params") or {}}


class _Subnets:
    """The Kea subnets as the batch will leave them, in row order: what a reservation row is checked against (``validate_kea`` looks the subnet
    of a reservation up in the inventory; a row that points to a subnet an earlier row adds must find it there). A row's own check sees the
    effect of the rows BEFORE it only."""

    def __init__(self, net):
        self.net = net
        self.subnets: list[NetKeaSubnet] = list(net.kea_subnets)

    def view(self):
        return self.net.model_copy(update={"kea_subnets": list(self.subnets)})

    def apply(self, index: int, kind: str, action: str, uuid: str | None, before: dict, fields: dict) -> None:
        if kind != "kea_subnet":
            return
        if action == "del":
            self.subnets = [s for s in self.subnets if s.uuid != uuid]
            return
        merged = {**before, **fields} if action == "set" else dict(fields)
        entry = NetKeaSubnet(uuid=uuid if action == "set" else f"$ref:{index}", subnet=merged.get("subnet", ""), pools=merged.get("pools", ""),
                             routers=merged.get("option_data.routers", ""), dns_servers=merged.get("option_data.domain_name_servers", ""),
                             description=merged.get("description", ""))
        if action == "set":
            self.subnets = [entry if s.uuid == uuid else s for s in self.subnets]
        else:
            self.subnets.append(entry)


def _switch(value) -> bool | None:
    """A switch field of a row as it will be sent: True, False, or None when the row does not name it (or names something else)."""
    if isinstance(value, bool):
        return value
    text = str(value).strip() if value is not None else ""
    return {"1": True, "0": False}.get(text)


class _Peers:
    """The Kea peers as the batch will leave them, in row order (1.45 K2): what the settings row that switches the high availability on is judged against
    (``kea_ha_guard`` reads the peers of the FIREWALL, which do not hold what the rows before it add). Started only when the batch has a peer row; a list
    that could not be read stays None and the row is judged against the firewall's own list, as a single change would be."""

    def __init__(self) -> None:
        self.peers: list[dict] | None = None

    async def start(self, host: OpnsenseHost) -> None:
        self.peers = await kea_ha_guard._peers(host)

    def ahead(self, kind: str, ha_off: bool) -> dict | None:
        """What ``kea_ha_guard.read`` gets for a row of this kind: the peers so far (a peer row and the HA switch), and with ``ha_off`` that the HA is off at the end."""
        out: dict = {}
        if kind in ("kea_peer", "kea_settings") and self.peers is not None:
            out["peers"] = self.peers
        if kind == "kea_peer" and ha_off:
            out["ha_on"] = False
        return out or None

    def apply(self, action: str, uuid: str | None, before: dict, fields: dict) -> None:
        if self.peers is None:
            return
        after = {} if action == "del" else ({**before, **fields} if action == "set" else dict(fields))
        self.peers = kea_ha_guard.after_peers(self.peers, action, uuid, after)


@memoized
async def _blank_template(host: OpnsenseHost, kind: str) -> dict:
    return explode(await opnsense_client.get_network_item(host, kind, None))


async def _lossy_fields(host: OpnsenseHost, kind: str, uuid: str) -> list[str]:
    """The fields of an object that a "del" cannot bring back: the ones OPNexus does not send (outside the whitelist) whose value differs from
    the firewall's blank form. Names only; a secret field would be checked for "not empty" and never kept (no batch kind has one)."""
    try:
        node = explode(await opnsense_client.get_network_item(host, kind, uuid))
        blank = await _blank_template(host, kind)
    except OpnsenseAPIError:
        return ["(unreadable)"]
    secret = ncs.SECRET_FIELDS.get(kind, set())
    mine, template = flatten(kind, node), flatten(kind, blank)
    out = []
    for key in sorted(set(node) | set(blank)):
        if key in ncs.FIELDS[kind] or key == "uuid":
            continue
        if key in secret:
            if node.get(key):
                out.append(key)
        elif mine.get(key, "") != template.get(key, ""):
            out.append(key)
    return out


@memoized
async def _raw_reservations(host: OpnsenseHost) -> list[dict]:
    """The Kea reservation rows as the firewall lists them: ``subnet`` is the subnet's UUID there (the inventory keeps the display value)."""
    data = await opnsense_client.search_kea_reservations(host)
    return [r for r in (data.get("rows") if isinstance(data, dict) else None) or [] if isinstance(r, dict)]


def _network_of(text: str):
    from app.services.network_kinds_core import network
    return network(text) if text else None


def _row_effect(row: dict) -> dict:
    """What a planned row leaves behind, as the values the batch checks compare: after (None for a delete)."""
    plan = row["plan"]
    if row["action"] == "del":
        return {}
    return {**plan["_before"], **plan["_fields"]} if row["action"] == "set" else dict(plan["_fields"])


# The keys of an add that ``_batch_checks`` judges itself (key text as ``entry_key_taken`` names it).
BATCH_JUDGED_KEYS = {"kea_subnet": {"subnet"}, "kea_reservation": {"ip_address", "subnet, hw_address"}, "dhcp_host": {"ip", "host, domain"}}


def _add_block(row: dict, code: str, **params) -> None:
    if not any(b["code"] == code for b in row["blocks"]):
        row["blocks"].append(risk(code, **params))


async def _release_option_blocks(host: OpnsenseHost, planned: list[dict]) -> None:
    """The row of a delete of an own option reads the firewall as it is NOW and so sees the subnet or reservation that lists the option, although this
    same batch deletes that object in an EARLIER row (the way back of a migration, P2-21). That block (``dhcp_option_in_use``) is lifted when every user
    that is left is deleted by a row before this one, and all users could be read. A user deleted by a LATER row, a user that is only changed, or users
    that could not all be read keep the block."""
    for row in planned:
        if row["action"] != "del" or row["kind"] not in dhcp_option_refs.USERS or not any(b["code"] == "dhcp_option_in_use" for b in row["blocks"]):
            continue
        users, complete = await dhcp_option_refs.user_keys(host, row["kind"], row["uuid"])
        gone = {(r["kind"], r["uuid"]) for r in planned if r["action"] == "del" and r["index"] < row["index"]}
        if complete and users and users <= gone:
            row["blocks"] = [b for b in row["blocks"] if b["code"] != "dhcp_option_in_use"]


def _ips_of(value) -> set[str]:
    """The addresses of a dnsmasq host's ``ip`` field (it may list several), each in one spelling so that two spellings of one address meet."""
    out: set[str] = set()
    for part in str(value or "").split(","):
        part = part.strip()
        if part:
            try:
                out.add(str(ipaddress.ip_address(part)))
            except ValueError:
                out.add(part.lower())
    return out


def _host_name_of(host, domain) -> tuple[str, str] | None:
    host = str(host or "").strip().lower()
    return (host, str(domain or "").strip().lower()) if host else None


def _dhcp_host_clashes(rows: list[dict], planned: list[dict], net) -> None:
    """dnsmasq: one name and one address belong to one host (G4 fix, review A M-2: the CSV parse says so, but a batch waits for approval, and a hand-made
    batch or an undo never went through the parse). The state AFTER all rows is judged against the firewall as it is now: a row that gives a host a name
    or an address another entry holds in that state is a block (like a Kea reservation twice). A row that only repeats what its host holds is left alone,
    so an entry that is a duplicate on the firewall already is not blocked for an edit of its description. UNCHECKED: whether dnsmasq refuses to start
    with a duplicate address (the write is refused here either way)."""
    state: dict[str, tuple[tuple[str, str] | None, set[str]]] = {
        h.uuid: (_host_name_of(h.host, h.domain), _ips_of(h.ip)) for h in net.dhcp_hosts}
    held = dict(state)
    touched: dict[str, int] = {}
    for row in planned:
        if row["kind"] != "dhcp_host":
            continue
        key = row["uuid"] if row["action"] != "add" else f"$ref:{row['index']}"
        if row["action"] == "del":
            state.pop(key, None)
            continue
        effect = _row_effect(row)
        state[key] = (_host_name_of(effect.get("host"), effect.get("domain")), _ips_of(effect.get("ip")))
        touched[key] = row["index"]
    for key, index in touched.items():
        name, ips = state[key]
        old_name, old_ips = held.get(key, (None, set()))
        new_name, new_ips = (name if name != old_name else None), (ips - old_ips)
        for other, (other_name, other_ips) in state.items():
            if other == key:
                continue
            clash = (new_name is not None and other_name == new_name) or bool(new_ips & other_ips)
            if clash:
                _add_block(rows[index], "batch_duplicate_dhcp_host", name=".".join(part for part in name if part) if name else "", ip=", ".join(sorted(new_ips & other_ips)))
                break


async def _batch_checks(db: AsyncSession, host: OpnsenseHost, rows: list[dict], net) -> None:
    """What the rows do to each other and to the firewall that no single row shows (all of it ends in a block or a risk of the row)."""
    planned = [r for r in rows if r["verdict"] != "error"]
    # An add with nothing in it would be skipped and leave a hole where a later row points to.
    for row in planned:
        if row["action"] == "add" and not row["plan"]["changes"]:
            _add_block(row, "batch_add_empty")

    # --- Kea: the same address twice, the same subnet twice (the firewall may accept it and Kea then not start: strict side, UNCHECKED) ---
    live_ip = {r.uuid: r.ip_address for r in net.kea_reservations}
    owner: dict[str, str] = {}                                 # key of a reservation -> address (live or by a row)
    owner.update({k: v for k, v in live_ip.items() if v})
    touched: dict[str, int] = {}
    for row in planned:
        if row["kind"] != "kea_reservation":
            continue
        key = row["uuid"] if row["action"] != "add" else f"$ref:{row['index']}"
        if row["action"] == "del":
            owner.pop(key, None)
            continue
        ip = (_row_effect(row).get("ip_address") or "").strip()
        if ip:
            owner[key] = ip
            touched[key] = row["index"]
        else:
            owner.pop(key, None)
    by_ip: dict[str, list[str]] = defaultdict(list)
    for key, ip in owner.items():
        by_ip[ip].append(key)
    for ip, keys in by_ip.items():
        if len(keys) > 1:
            for key in keys:
                if key in touched:
                    _add_block(rows[touched[key]], "batch_duplicate_reservation", ip=ip)
    macs: dict[tuple[str, str], list[int]] = defaultdict(list)
    for row in planned:
        if row["kind"] != "kea_reservation" or row["action"] == "del":
            continue
        effect = _row_effect(row)
        for mac in ncs._macs(effect.get("hw_address", "")):
            macs[(effect.get("subnet", ""), mac)].append(row["index"])
    for (_subnet, mac), indices in macs.items():
        if len(indices) > 1:
            for i in indices:
                _add_block(rows[i], "batch_duplicate_reservation", mac=mac)

    cidrs: dict[str, str] = {s.uuid: str(_network_of(s.subnet) or s.subnet) for s in net.kea_subnets if s.subnet}
    touched_subnets: dict[str, int] = {}
    for row in planned:
        if row["kind"] != "kea_subnet":
            continue
        key = row["uuid"] if row["action"] != "add" else f"$ref:{row['index']}"
        if row["action"] == "del":
            cidrs.pop(key, None)
            continue
        text = _row_effect(row).get("subnet", "")
        cidrs[key] = str(_network_of(text) or text)
        touched_subnets[key] = row["index"]
    by_cidr: dict[str, list[str]] = defaultdict(list)
    for key, cidr in cidrs.items():
        by_cidr[cidr].append(key)
    for cidr, keys in by_cidr.items():
        if len(keys) > 1:
            for key in keys:
                if key in touched_subnets:
                    _add_block(rows[touched_subnets[key]], "batch_duplicate_subnet", subnet=cidr)

    _dhcp_host_clashes(rows, planned, net)

    # --- Kea peers: a name and an address belong to one peer (1.45 K2). The firewall refuses a duplicate ("Duplicate entry exists", 26.7.10, LIVE-K0) after the first
    # peer is written: the batch would be taken back; the row says so now. A duplicate with a peer that exists is the block of the single row (``dhcp_option_duplicate``).
    for field, fold in (("name", str.casefold), ("url", str.lower)):
        held: dict[str, list[int]] = defaultdict(list)
        for row in planned:
            if row["kind"] == "kea_peer" and row["action"] != "del" and (value := str(_row_effect(row).get(field) or "").strip()):
                held[fold(value)].append(row["index"])
        for value, indices in held.items():
            if len(indices) > 1:
                for i in indices:
                    _add_block(rows[i], "batch_duplicate_peer", field=field, value=value[:80])

    # --- deletes that cannot be taken back or that break something ---
    for row in planned:
        if row["action"] != "del":
            continue
        if row["kind"] == "dns_host":
            aliases = next((w for w in row["warnings"] if w["code"] == "dns_host_aliases_deleted"), None)
            if aliases and (aliases["params"].get("count") or 0) > 0:
                # The firewall deletes the alias names together with the override; a take-back could not bring them back.
                _add_block(row, "batch_del_cascades", count=aliases["params"]["count"])
        row["lossy"] = await _lossy_fields(host, row["kind"], row["uuid"])
        if row["lossy"]:
            row["risks"].append(risk("batch_del_not_restorable", fields=", ".join(row["lossy"])))
    await _release_option_blocks(host, planned)
    deleted_subnets = [r for r in planned if r["action"] == "del" and r["kind"] == "kea_subnet"]
    if deleted_subnets:
        reservations = await _raw_reservations(host)
        state: dict[str, str | None] = {str(r.get("uuid")): (str(r["subnet"]) if r.get("subnet") else None) for r in reservations}
        for row in planned:
            if row["kind"] == "kea_reservation":
                if row["action"] == "del":
                    state.pop(row["uuid"], None)
                elif row["action"] == "set" and "subnet" in row["plan"]["_fields"]:
                    state[row["uuid"]] = row["plan"]["_fields"]["subnet"]
                elif row["action"] == "add":
                    # A reservation this batch adds before the delete points to its subnet as well (C4); no subnet at all counts as "unknown".
                    state[f"$ref:{row['index']}"] = str(_row_effect(row).get("subnet") or "") or None
            elif row["kind"] == "kea_subnet" and row["action"] == "del":
                # The reservations that still point to it after the rows BEFORE this one (a reservation row after it cannot be told).
                if any(subnet == row["uuid"] or subnet is None for subnet in state.values()):
                    _add_block(row, "batch_del_referenced")


def _first_kea_row(rows: list[dict]) -> dict | None:
    return next((r for r in rows if r["verdict"] in ("new", "change") and service_of(r["kind"]) == "kea"), None)


async def _migration_checks(host: OpnsenseHost, rows: list[dict], net) -> list[dict]:
    """The prerequisites of the move to Kea (P2-20), judged AGAIN when the batch is previewed and executed (the page checked them when it made the plan, minutes
    or hours earlier; an approval is used later still). A state that cannot be read is a block. Returns the risks of the batch as a whole."""
    first = _first_kea_row(rows)
    if first is None:
        return []
    try:
        node = flatten("kea_settings", await opnsense_client.get_settings_item(
            host, "kea_settings", [kea_settings_guard.ENABLED, kea_settings_guard.INTERFACES, kea_settings_guard.MANUAL]))
    except OpnsenseAPIError:
        node = None
    if node is None or kea_settings_guard.ENABLED not in node or kea_settings_guard.INTERFACES not in node:
        _add_block(first, "migration_kea_state_unreadable")
        return []
    if node.get(kea_settings_guard.MANUAL, "") == "1":
        _add_block(first, "migration_kea_manual")
    served = kea_settings_guard._ids(node[kea_settings_guard.INTERFACES]) if node[kea_settings_guard.ENABLED] == "1" else set()
    addresses = {i.identifier: [a.address for a in i.addresses] for i in net.interfaces if i.identifier in served}
    for row in rows:
        if row["verdict"] == "new" and row["kind"] == "kea_reservation":
            # a batch that holds only reservations (the second batch of a split, into a subnet the first one made): Kea may have been switched on for
            # that interface in between, and the reservation would be handed out at once
            try:
                ip = ipaddress.ip_address(str(_row_effect(row).get("ip_address", "")))
            except ValueError:
                continue
            for identifier, found in sorted(addresses.items()):
                if any(_in_network_of(ip, text) for text in found):
                    _add_block(row, "migration_kea_serves_interface", interface=identifier)
            continue
        if row["verdict"] != "new" or row["kind"] != "kea_subnet":
            continue
        network = _network_of(_row_effect(row).get("subnet", ""))
        if network is None:
            continue
        for identifier, found in sorted(addresses.items()):
            if any(_inside(network, text) for text in found):
                _add_block(row, "migration_kea_serves_interface", interface=identifier)       # the new subnet would be handed out at once, before anything is checked
        for existing in net.kea_subnets:
            other = _network_of(existing.subnet or "")
            if other is not None and other != network and other.version == network.version and other.overlaps(network):
                _add_block(row, "migration_kea_overlaps", existing=str(other))               # an equal one is `batch_duplicate_subnet`; Kea refuses to load overlapping subnets
    return [risk("migration_kea_running", interfaces=", ".join(sorted(served)))] if served else []


def _in_network_of(ip, address_text: str) -> bool:
    try:
        return ip in ipaddress.ip_interface(address_text).network
    except ValueError:
        return False


def _inside(network, address_text: str) -> bool:
    try:
        return ipaddress.ip_interface(address_text).ip in network
    except ValueError:
        return False


def _pending_saved(events: list[AuditEvent]) -> list[AuditEvent]:
    """THE criterion of "a batch that was saved (``defer_apply``) and is not applied since": the last end row of its batch says "saved" and it names Kea,
    and no later applied batch or single change has reconfigured Kea (the reconfigure applies the whole section, so the saved rows are live then and
    nothing is pending). The HA card (``saved_pending``) and the warning of the next preview (``_unfinished``) both ask this one function, so the card and
    the warning cannot disagree. ``events`` are the ``network_batch`` and ``network`` rows of one firewall."""
    last: dict[str, AuditEvent] = {}
    for event in events:
        if event.kind == "network_batch" and event.status in TERMINAL and event.entity_id:
            last[event.entity_id] = event
    pending = []
    for saved in last.values():
        if saved.status != "saved" or "kea" not in ((saved.details or {}).get("services") or []):
            continue

        def reconfigured_kea(e: AuditEvent) -> bool:
            if e.created_at <= saved.created_at or e.status not in ("applied", "unverified"):
                return False
            if e.kind == "network_batch":
                return "kea" in ((e.details or {}).get("services") or [])
            return str(e.action or "").startswith("kea_") and (e.details or {}).get("batch_id") != saved.entity_id
        if not any(reconfigured_kea(e) for e in events):
            pending.append(saved)
    return pending


async def _batch_events(db: AsyncSession, host: OpnsenseHost) -> list[AuditEvent]:
    since = datetime.now(timezone.utc) - timedelta(days=UNFINISHED_DAYS)
    return list((await db.scalars(select(AuditEvent).where(AuditEvent.kind.in_(("network_batch", "network")), AuditEvent.host_id == str(host.id),
                                                           AuditEvent.created_at >= since).order_by(AuditEvent.created_at, AuditEvent.id))).all())


async def _unfinished(host: OpnsenseHost) -> dict | None:
    """The last batch of this firewall (7 days) that ended half-way, or has not ended long after it started: it left objects the firewall will
    apply with the next apply of that service. A batch that was only saved counts once it is still pending in the sense of ``_pending_saved`` (the
    criterion of the HA card) for ``SAVED_PENDING_S``; one that a later apply has put live, or that was applied itself, does not warn."""
    async with SessionLocal() as db:
        events = await _batch_events(db, host)
    batch_events = [e for e in events if e.kind == "network_batch"]
    pending_ids = {e.entity_id for e in _pending_saved(events)}
    ended: dict[str, str] = {}
    ended_at: dict[str, datetime] = {}
    started: dict[str, AuditEvent] = {}
    for event in batch_events:
        if event.status in TERMINAL:
            ended[event.entity_id] = event.status
            ended_at[event.entity_id] = event.created_at
        elif event.status == "started":
            started[event.entity_id] = event
    now = datetime.now(timezone.utc)
    found = None
    for batch_id, event in started.items():
        status = ended.get(batch_id)
        stale_save = status == "saved" and batch_id in pending_ids and now - ended_at[batch_id] > timedelta(seconds=SAVED_PENDING_S)
        if status in BAD_ENDS or stale_save or (status is None and now - event.created_at > timedelta(seconds=INTERRUPTED_AFTER)):
            found = {"batch_id": batch_id, "services": ", ".join((event.details or {}).get("services") or []) or "-"}
    return found


async def saved_pending(db: AsyncSession, host: OpnsenseHost) -> dict | None:
    """The newest batch of this firewall (7 days) that was SAVED (``defer_apply``) and not applied since: its rows are in the configuration, the service has
    not been told. The HA card shows it ("saved, not applied yet"), so a half-finished Kea HA setup does not look like "HA on". The criterion is
    ``_pending_saved`` (shared with the warning of the preview). Reads the history only; no firewall is asked and nothing is written.
    ``{"batch_id", "saved_at", "label"}`` or None."""
    pending = _pending_saved(await _batch_events(db, host))
    if not pending:
        return None
    newest = max(pending, key=lambda e: (e.created_at, str(e.id)))
    return {"batch_id": str(newest.entity_id), "saved_at": newest.created_at, "label": (newest.entity_name or "")[:255]}


async def build_plan(db: AsyncSession, host: OpnsenseHost, request: NetworkBatchRequest, *, fresh: bool = False) -> dict:
    """Every row planned against the firewall. ``fresh`` (the execute step): the reads that are throttled for a preview are made anyway.
    Raises OpnsenseAPIError when the firewall cannot be read (the caller answers 502); row problems are rows, not exceptions."""
    validate_request(request, plan_age=False)      # the age of a plan is judged where a call comes in (the routes, the approval request), not where an approver decides or a stored call is replayed
    rows: list[dict] = []
    with read_memo():
        net = await network_service.get_host_network(host)
        future = _Subnets(net)
        peers = _Peers()
        if any(i.kind == "kea_peer" for i in request.items):
            await peers.start(host)
        ha_off = any(i.kind == "kea_settings" and _switch(i.fields.get(kea_ha_guard.ENABLED)) is False for i in request.items)
        gone: set[str] = set()      # RV30: the objects an earlier row deletes or edits: an add that takes their place is not "an entry that is there already"
        for i, item in enumerate(request.items):
            refs = refs_of(item.kind, item.fields)
            ref = refs[0] if refs else None
            row = {"index": i, "kind": item.kind, "action": item.action, "uuid": item.uuid, "plan": None, "error": None, "verdict": "error",
                   "ref": {"field": ref[0], "index": ref[1]} if ref else None, "refs": [{"field": f, "index": n} for f, n in refs],
                   "changes": [], "labels": {}, "risks": [], "warnings": [],
                   "blocks": [], "lossy": [], "token": None, "fields": {}, "before": {}}
            rows.append(row)
            broken = next((n for _f, n in refs if rows[n]["verdict"] == "error"), None)
            if broken is not None:
                row["error"] = {"code": "ref_target_error", "params": {"index": broken}}
                continue
            try:
                plan = await ncs.preview(db, host, item.kind, item.action, item.uuid, item.fields, fresh=fresh, net=future.view(),
                                         ahead=peers.ahead(item.kind, ha_off), skip_uuids=frozenset(gone))
            except HTTPException as exc:
                row["error"] = _error_of(exc)
                continue
            if item.uuid and item.action in ("del", "set"):
                gone.add(item.uuid)
            row.update(plan=plan, changes=plan["changes"], labels=plan.get("labels") or {}, risks=list(plan["risks"]),
                       warnings=list(plan["warnings"]), blocks=list(plan["blocks"]), token=plan["token"], fields=plan["_fields"],
                       before=plan["_before"])
            if item.action == "add" and item.kind in BATCH_JUDGED_KEYS:
                # these keys are judged on the state AFTER all rows by ``_batch_checks`` (a row that deletes the holder first is fine): its own blocks say it
                row["blocks"] = [b for b in row["blocks"] if not (b["code"] == "entry_key_taken" and b["params"].get("key") in BATCH_JUDGED_KEYS[item.kind])]
            if item.action == "add" and any(w["code"] == "entry_exists_same" for w in plan["warnings"]):
                # The dialog lets a person tick "create it anyway"; a batch has no tick, and a second identical entry written by a list is never what the list meant (RV30).
                # The warning stays out of the row: the block says it.
                row["warnings"] = [w for w in row["warnings"] if w["code"] != "entry_exists_same"]
                _add_block(row, "batch_entry_exists")
            row["verdict"] = "new" if item.action == "add" else "change" if item.action == "del" or plan["changes"] else "same"
            future.apply(i, item.kind, item.action, item.uuid, plan["_before"], plan["_fields"])
            if item.kind == "kea_peer":
                peers.apply(item.action, item.uuid, plan["_before"], plan["_fields"])

        await _batch_checks(db, host, rows, net)
        planned = [r for r in rows if r["verdict"] != "error"]
        services = [s for s in SERVICE_ORDER if any(service_of(r["kind"]) == s for r in planned if r["verdict"] in ("new", "change"))]
        ha: dict[str, dict] = {}
        batch_risks: list[dict] = []
        for service in [s for s in SERVICE_ORDER if any(service_of(r["kind"]) == s for r in planned)]:
            role = await ha_sync_service.sync_role(db, host, HA_ITEM[service])
            ha[service] = {"role": role.role, "source_host": role.source_host}
            # Only a service the batch writes to has something to be warned about (rows that stay as they are cannot be overwritten by a sync).
            for row in (r for r in planned if service_of(r["kind"]) == service and r["verdict"] in ("new", "change")):
                # A Kea receiver is blocked in the row itself (P2-05: kea_ha_sync_target) and the batch takes the row's blocks over.
                # "unknown" because of unreadable nodes only: with nothing unreadable (P2-02/S-2: a sync target that is no node's address) the
                # row itself already warns ("..._target_unclear"), and a risk without a host to name would say nothing.
                if request.source == "migration" and service == "kea" and role.role == "unknown":
                    _add_block(row, "migration_kea_sync_unknown")        # an unreadable partner is an unreadable state: the objects might be overwritten by the sync
                if service in ("unbound", "kea") and role.role == "unknown" and role.unreadable:
                    row["risks"].append(risk("batch_ha_role_unknown", service=service, hosts=", ".join(role.unreadable)))
                elif service == "dnsmasq" and role.role == "receiver":
                    row["risks"].append(risk("batch_ha_sync_target", source=role.source_host))
        if request.source == "migration":
            batch_risks.extend(await _migration_checks(host, rows, net))
        unfinished = await _unfinished(host)
        if unfinished:
            batch_risks.append(risk("network_batch_unfinished", **unfinished))

        adds: dict[str, str] = {}
        adds_snapshot: dict[str, set[str]] = {}
        for kind in sorted({r["kind"] for r in planned if r["action"] == "add"}):
            current = await opnsense_client.list_network_item_uuids(host, kind)
            adds_snapshot[kind] = set(current)
            adds[kind] = hashlib.sha256("\n".join(sorted(current)).encode()).hexdigest()

    has_error = any(r["verdict"] == "error" for r in rows)
    basis: dict = {"v": 1, "rows": [r["token"] for r in rows], "adds": adds}
    if request.defer_apply:
        basis["defer"] = True        # the same rows saved only are another call than the same rows applied: an approval of the one is no approval of the other
    token = None if has_error else hashlib.sha256(json.dumps(basis, sort_keys=True).encode()).hexdigest()
    writes = [r for r in rows if r["verdict"] in ("new", "change")]
    risk_pairs = [(r["index"], e) for r in planned for e in r["risks"]] + [(None, e) for e in batch_risks]
    blocks = _group([(r["index"], e) for r in planned for e in r["blocks"]])
    public = {
        "token": token,
        "can_execute": not has_error and not blocks and bool(writes),
        "requires_acknowledgement": bool(risk_pairs),
        "host_id": str(host.id), "host_name": host.name, "management_device": net.management_device,
        "rows": [{"index": r["index"], "kind": r["kind"], "action": r["action"], "uuid": r["uuid"], "verdict": r["verdict"],
                  "changes": r["changes"], "labels": r["labels"], "risks": r["risks"], "warnings": r["warnings"], "blocks": r["blocks"],
                  "error": r["error"], "ref": r["ref"], "refs": r["refs"], "lossy_fields": r["lossy"]} for r in rows],
        "risks": _group(risk_pairs),
        "warnings": _group([(r["index"], e) for r in planned for e in r["warnings"]]),
        "blocks": blocks,
        "services": services, "ha": ha,
        "counts": {"rows": len(rows), "new": sum(r["verdict"] == "new" for r in rows), "change": sum(r["verdict"] == "change" for r in rows),
                   "same": sum(r["verdict"] == "same" for r in rows), "error": sum(r["verdict"] == "error" for r in rows), "writes": len(writes)},
        "revisions_max": 2 * len(writes), "budget_s": BUDGET_S, "deferred": request.defer_apply,
    }
    return {"public": public, "rows": rows, "token": token, "adds_snapshot": adds_snapshot, "services": services}


async def preview(db: AsyncSession, host: OpnsenseHost, request: NetworkBatchRequest) -> dict:
    return (await build_plan(db, host, request))["public"]


def _cache_key(host: OpnsenseHost, request: NetworkBatchRequest) -> tuple[str, str]:
    body = {"items": [i.model_dump() for i in request.items], "source": request.source, "label": request.label, "defer_apply": request.defer_apply}
    return str(host.id), hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


def cached_preview(host: OpnsenseHost, request: NetworkBatchRequest) -> dict | None:
    """A preview made for showing in the last DISPLAY_CACHE_S seconds, or None. Only for what is shown (the screen, the picture of an approval
    request): the gate, the approval decision and the execute always read anew."""
    entry = _display_cache.get(_cache_key(host, request))
    if entry is not None and _wall_clock() - entry[0] <= DISPLAY_CACHE_S:
        return entry[1]
    return None


def remember_preview(host: OpnsenseHost, request: NetworkBatchRequest, plan: dict) -> None:
    now = _wall_clock()
    for key in [k for k, (at, _p) in _display_cache.items() if now - at > DISPLAY_CACHE_S]:
        del _display_cache[key]
    while len(_display_cache) >= DISPLAY_CACHE_MAX:
        del _display_cache[next(iter(_display_cache))]
    _display_cache[_cache_key(host, request)] = (now, plan)


async def guarded_preview(db: AsyncSession, host: OpnsenseHost, request: NetworkBatchRequest, *, interval: bool = True, limit: bool = True) -> dict:
    """A preview that reads from the firewall, behind the gate of the preview route: at most PREVIEW_PARALLEL at a time in this process (429 when
    they are all busy; this check comes first, so a refused call does not use up the firewall's slot) and, with ``interval``, one per
    firewall every PREVIEW_INTERVAL seconds. The approval decision reads without the interval (the approver comes seconds after the request).
    ``limit=False`` (only the gate's replay check of an approved call: its caller holds a valid, single-use approval) reads without either."""
    if not limit:
        return await preview(db, host, request)
    if _previews.locked():
        raise api_error(429, ErrorCode.NETWORK_BATCH_THROTTLED, wait=PREVIEW_INTERVAL)
    if interval:
        wait = dhcp_leases.claim(host.id, "batch_preview", PREVIEW_INTERVAL)
        if wait:
            raise api_error(429, ErrorCode.NETWORK_BATCH_THROTTLED, wait=wait)
    async with _previews:
        return await preview(db, host, request)


# ── Execute ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _batch_audit(host: OpnsenseHost, batch_id: str, label: str, source: str) -> dict:
    return {"kind": "network_batch", "action": "batch.execute", "entity_id": batch_id, "entity_name": (label or source)[:255],
            "host_id": str(host.id), "host_name": host.name}


async def _persist_row(host: OpnsenseHost, run: dict, entry: dict, status: str, message: str | None = None, **extra) -> None:
    """The sub-row of one written object, like the audit row of a single change plus ``batch_id`` and ``index``; one per step (append-only)."""
    row = entry["row"]
    details = {"before": row["before"], "after": ncs._public(entry["kind"], entry["send"]) if entry["action"] != "del" else None,
               "risks": _codes(row["risks"]), "warnings": _codes(row["warnings"]), "batch_id": run["batch_id"], "index": entry["index"], "ref": row["ref"], **extra}
    name = row["fields"].get("name") or row["fields"].get("hostname") or row["fields"].get("description") or row["before"].get("description") or entry["kind"]
    await audit_service.persist(kind="network", action=f"{entry['kind']}.{entry['action']}"[:40], entity_id=entry.get("uuid"), entity_name=str(name)[:255],
                                host_id=str(host.id), host_name=host.name, status=status, message=message, details=details)


async def _persist_batch(host: OpnsenseHost, run: dict, status: str, message: str | None = None, **extra) -> None:
    run["event_id"] = await audit_service.persist(**_batch_audit(host, run["batch_id"], run["label"], run["source"]), status=status, message=message,
                                                  details={**run["details"], **extra})


async def flag_interrupted(host: OpnsenseHost) -> None:
    """A batch of this firewall that "started" long ago and never ended: the process died in it. It gets its end row, so the alarm and the next
    preview can say so (the next execute does this before it plans)."""
    since = datetime.now(timezone.utc) - timedelta(days=UNFINISHED_DAYS)
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "network_batch", AuditEvent.host_id == str(host.id),
                                                            AuditEvent.created_at >= since).order_by(AuditEvent.created_at))).all()
    ended = {e.entity_id for e in events if e.status in TERMINAL}
    now = datetime.now(timezone.utc)
    for event in events:
        if event.status == "started" and event.entity_id not in ended and now - event.created_at > timedelta(seconds=INTERRUPTED_AFTER):
            ended.add(event.entity_id)
            await audit_service.persist(kind="network_batch", action="batch.execute", entity_id=event.entity_id, entity_name=event.entity_name,
                                        host_id=str(host.id), host_name=host.name, status="interrupted",
                                        message="Sammeländerung ohne Ende: der Prozess wurde unterbrochen",
                                        details={"batch_id": event.entity_id, "backup_id": (event.details or {}).get("backup_id"),
                                                 "services": (event.details or {}).get("services") or []})


def _valid_uuid(value) -> bool:
    return isinstance(value, str) and bool(UUID_PATTERN.match(value))


async def _safe(call) -> bool:
    """An audit write that must not stop the work: a batch that has written to the firewall has to be taken back or finished whatever the audit
    log does. The failure is logged by its type only (never the text: it may carry values)."""
    try:
        await call
        return True
    except Exception as exc:  # noqa: BLE001
        log.error("batch audit write failed: %s", type(exc).__name__)
        return False


def _resolve_send(row: dict, created: dict[int, str]) -> dict:
    """The fields as they are sent: a "$ref:<row>" in a field that can hold one becomes the uuid the firewall gave that row (only from this
    run's own confirmed adds, never from the request). A list field is resolved part by part (an id that is no reference stays as it is)."""
    send = dict(row["fields"])
    for (ref_kind, field) in REF_FIELDS:
        value = send.get(field)
        if row["kind"] != ref_kind or not isinstance(value, str) or not row["refs"] or not any(r["field"] == field for r in row["refs"]):
            continue
        resolved = []
        for part in _parts(ref_kind, field, value):
            if REF.match(part):
                target = int(part[5:])
                if target not in created:
                    raise KeyError(target)
                resolved.append(created[target])
            else:
                resolved.append(part)
        send[field] = ",".join(resolved)
    return send


async def _write(host: OpnsenseHost, kind: str, action: str, uuid: str | None, fields: dict) -> dict:
    """One write of a row: a settings object has its own call (no uuid, only "set"), every other kind the call of its table."""
    if kind in BATCH_SETTINGS_KINDS:
        return await opnsense_client.write_settings_item(host, kind, fields)
    return await opnsense_client.write_network_item(host, kind, action, uuid, fields)


async def _same_as(host: OpnsenseHost, kind: str, uuid: str | None, expected: dict) -> bool:
    if kind in BATCH_SETTINGS_KINDS:
        return (await ncs._verify(host, kind, "set", None, expected))[0]
    try:
        actual = flatten(kind, await opnsense_client.get_network_item(host, kind, uuid))
    except OpnsenseAPIError:
        return False
    return not ncs._matches(expected, actual, ncs.SECRET_FIELDS.get(kind, set()), kind)      # 1.46 V4: a list field (ra_mode) is the same in any order


async def _reconcile(host: OpnsenseHost, run: dict, row: dict, send: dict) -> tuple[str, str | None, list[str]]:
    """What an unclear answer (timeout, 5xx, an add without a uuid) did: ("written", uuid, []) | ("not_written", None, []) | ("unknown", None, candidates).
    add: the uuids of the kind now minus the uuids at preview minus the ones this batch made; set: written (setting it back is safe); del: gone or not."""
    kind, action = row["kind"], row["action"]
    if action == "set":
        return "written", row["uuid"], []
    try:
        current = set(await opnsense_client.list_network_item_uuids(host, kind))
    except OpnsenseAPIError:
        return "unknown", None, []
    if action == "del":
        return ("written" if row["uuid"] not in current else "not_written"), row["uuid"], []
    new = current - run["adds_snapshot"].get(kind, set()) - run["batch_created"][kind]
    if not new:
        return "not_written", None, []
    if len(new) == 1:
        candidate = next(iter(new))
        if _valid_uuid(candidate) and await _same_as(host, kind, candidate, send):
            return "written", candidate, []
    return "unknown", None, sorted(u for u in new if _valid_uuid(u))[:10]


async def _write_forward(host: OpnsenseHost, run: dict, writable: list[dict]) -> dict | None:
    """The rows in order. Returns None when all are written, else the failure {index, reason, ...}; whatever is written is in run["written"]."""
    for row in writable:
        run["current"] = row["index"]                      # the row being handled: an unexpected error names it
        if _clock() - run["t0"] > WRITE_DEADLINE:
            return {"index": row["index"], "reason": "deadline", "unknown": []}
        try:
            send = _resolve_send(row, run["created"])
        except KeyError:
            return {"index": row["index"], "reason": "ref_unresolved", "unknown": []}
        kind, action = row["kind"], row["action"]
        new_uuid, ambiguous, refused = row["uuid"], False, None
        run["inflight"] = row["index"]                    # until the answer is settled and recorded: an unexpected error here leaves this row unknown
        try:
            result = await _write(host, kind, action, row["uuid"], send)
            if action == "add":
                new_uuid = result.get("uuid") if isinstance(result, dict) else None
                ambiguous = not _valid_uuid(new_uuid)     # an add the firewall confirmed but gave no (usable) uuid for: it exists, we cannot name it
        except OpnsenseAmbiguousError:
            ambiguous = True
        except OpnsenseAPIError as exc:
            refused = exc
        if refused is not None:
            run["inflight"] = None
            return {"index": row["index"], "reason": "refused", "unknown": []}      # the firewall's own words may carry values: not kept
        if ambiguous:
            outcome, found, candidates = await _reconcile(host, run, row, send)
            if outcome == "written":
                await _record_written(host, run, row, send, found)
                run["inflight"] = None
                return {"index": row["index"], "reason": "ambiguous", "unknown": []}
            if outcome == "not_written":
                run["inflight"] = None
                return {"index": row["index"], "reason": "ambiguous", "unknown": []}
            run["inflight"] = None
            return {"index": row["index"], "reason": "ambiguous", "unknown": [{"index": row["index"], "kind": kind, "uuid": row["uuid"],
                                                                               "candidates": candidates, "what": "unknown"}]}
        await _record_written(host, run, row, send, new_uuid)
        run["inflight"] = None
    return None


async def _record_written(host: OpnsenseHost, run: dict, row: dict, send: dict, uuid: str | None) -> None:
    entry = {"index": row["index"], "kind": row["kind"], "action": row["action"], "uuid": uuid, "old_uuid": row["uuid"], "before": row["before"],
             "send": send, "row": row}
    run["written"].append(entry)
    if row["action"] == "add" and uuid:
        run["created"][row["index"]] = uuid
        run["batch_created"][row["kind"]].add(uuid)
    await _safe(_persist_row(host, run, entry, "written"))      # at once: a crash right after leaves evidence of what is on the firewall


def _remap(fields: dict, kind: str, uuid_map: dict[str, str]) -> dict:
    """An old uuid in a reference field becomes the uuid its object was brought back under (a list field: part by part)."""
    out = dict(fields)
    for (ref_kind, field) in (*REF_FIELDS, *PLAIN_ID_FIELDS):
        value = out.get(field)
        if kind != ref_kind or not isinstance(value, str):
            continue
        parts = _parts(kind, field, value)
        if any(part in uuid_map for part in parts):
            out[field] = ",".join(uuid_map.get(part, part) for part in parts)
    return out


async def _undo_add(host: OpnsenseHost, entry: dict) -> tuple[bool, str | None]:
    try:
        await opnsense_client.write_network_item(host, entry["kind"], "del", entry["uuid"], {})
        return True, None
    except OpnsenseAPIError as exc:
        # "not found" proves nothing and an unclear answer neither: look.
        try:
            present = entry["uuid"] in await opnsense_client.list_network_item_uuids(host, entry["kind"])
        except OpnsenseAPIError:
            return False, "unreadable"
        return (not present), (None if not present else "refused")


async def _undo_set(host: OpnsenseHost, run: dict, entry: dict) -> tuple[bool, str | None]:
    restore = _remap({k: entry["before"][k] for k in entry["send"] if k in entry["before"]}, entry["kind"], run["uuid_map"])
    if not restore:
        return True, None
    try:
        await _write(host, entry["kind"], "set", entry["uuid"], restore)
        return True, None
    except OpnsenseAPIError as exc:
        if isinstance(exc, OpnsenseAmbiguousError) and await _same_as(host, entry["kind"], entry["uuid"], restore):
            return True, None
        return False, "refused"


async def _undo_del(host: OpnsenseHost, run: dict, entry: dict) -> tuple[bool, str | None, str | None]:
    kind = entry["kind"]
    fields = _remap(dict(entry["before"]), kind, run["uuid_map"])
    try:
        pre = set(await opnsense_client.list_network_item_uuids(host, kind))
    except OpnsenseAPIError:
        pre = None
    new_uuid, ambiguous, error = None, False, None
    try:
        result = await opnsense_client.write_network_item(host, kind, "add", None, fields)
        new_uuid = result.get("uuid") if isinstance(result, dict) else None
        ambiguous = not _valid_uuid(new_uuid)
    except OpnsenseAmbiguousError:
        ambiguous, error = True, "unclear"
    except OpnsenseAPIError:
        return False, None, "refused"
    if ambiguous:
        if pre is None:
            return False, None, error or "no_uuid"
        try:
            new = set(await opnsense_client.list_network_item_uuids(host, kind)) - pre
        except OpnsenseAPIError:
            return False, None, error or "unreadable"
        if len(new) != 1 or not _valid_uuid(next(iter(new))) or not await _same_as(host, kind, next(iter(new)), fields):
            return False, None, error or "no_uuid"
        new_uuid = next(iter(new))
    run["uuid_map"][entry["old_uuid"]] = new_uuid
    return True, new_uuid, None


async def _compensate(host: OpnsenseHost, run: dict, failure: dict) -> tuple[str, list[dict], list[dict]]:
    """Takes back what was written, last row first, no apply. Returns (rolled_back | partial, steps, remaining). Each step is saved as it is made."""
    deadline = _clock() + COMPENSATION_DEADLINE
    steps: list[dict] = []
    remaining: list[dict] = list(failure.get("unknown") or [])
    for entry in reversed(run["written"]):
        step = {"index": entry["index"], "action": entry["action"], "status": "compensated", "restored_as": None}
        if _clock() > deadline:
            ok, error = False, "deadline"
        else:
            try:
                if entry["action"] == "add":
                    ok, error = await _undo_add(host, entry)
                elif entry["action"] == "set":
                    ok, error = await _undo_set(host, run, entry)
                else:
                    ok, step["restored_as"], error = await _undo_del(host, run, entry)
            except Exception as exc:  # noqa: BLE001 - a step that blew up is a step that failed; the others still run
                log.error("batch take-back step failed: %s", type(exc).__name__)
                ok, error = False, "error"
        if not ok:
            step["status"] = "compensation_failed"
            remaining.append({"index": entry["index"], "kind": entry["kind"], "uuid": entry["uuid"], "what": entry["action"], "error": error})
        steps.append(step)
        await _safe(_persist_row(host, run, entry, step["status"], error, restored_as=step["restored_as"]))
    # Look once per kind: what was added is gone, what was brought back is there.
    by_kind: dict[str, list[tuple[dict, dict]]] = defaultdict(list)
    for entry, step in zip(reversed(run["written"]), steps):
        if step["status"] == "compensated" and entry["action"] in ("add", "del"):
            by_kind[entry["kind"]].append((entry, step))
    for kind, pairs in by_kind.items():
        try:
            present = set(await opnsense_client.list_network_item_uuids(host, kind))
        except OpnsenseAPIError:
            present = None
        for entry, step in pairs:
            expected_present = entry["action"] == "del"
            uuid = step["restored_as"] if expected_present else entry["uuid"]
            if present is None or (uuid in present) != expected_present:
                step["status"] = "compensation_failed"
                remaining.append({"index": entry["index"], "kind": kind, "uuid": uuid, "what": "check", "error": "unreadable" if present is None else "mismatch"})
                await _safe(_persist_row(host, run, entry, "compensation_failed", "check"))
    return ("partial" if remaining else "rolled_back"), steps, remaining


async def _apply(host: OpnsenseHost, services: list[str], kinds_of: dict[str, str]) -> dict[str, str]:
    """One reconfigure per service (every one is tried, whatever an earlier one answered), then the service's status."""
    state: dict[str, str] = {}
    sample_done = False
    for service in services:
        try:
            if not sample_done:
                sample_done = True
                await opnsense_client._before_reload(host)       # the rule counters, once; the applies below must not sample again
            with opnsense_client.counters_already_sampled():
                await opnsense_client.reconfigure_network(host, kinds_of[service])
        except OpnsenseAPIError:
            state[service] = "failed"
            continue
        try:
            answer = await opnsense_client.service_status(host, service)
            running = str(answer.get("status", "")).strip().lower() == "running" if isinstance(answer, dict) else False
            state[service] = "ok" if running else await _stopped(host, service)
        except OpnsenseAPIError:
            state[service] = "unknown"  # the apply was confirmed but nobody says the service runs: not "ok" (fail closed; the status call of Kea and dnsmasq is UNCHECKED live)
    return state


async def _stopped(host: OpnsenseHost, service: str) -> str:
    """What a service that does not report "running" after its apply means. A switched-off Kea is stopped on purpose (the expected state while a migration
    prepares its objects) and is "ok"; only Kea that is switched ON and does not run failed (a configuration it refused stops it while the firewall still
    answered the apply with success: the rule of ``network_kinds_dhcp.kea_down``). Whether Kea is on is read fresh, twice (the restart takes a moment);
    a state that cannot be read is "unknown" (fail closed). Every other service that does not run stays "not_running"."""
    if service != "kea":
        return "not_running"
    for attempt in range(2):
        if attempt:
            await asyncio.sleep(network_kinds_dhcp.RECHECK_SECONDS)
        try:
            state = (await dhcp_service.detect(host, fresh=True)).kea
        except Exception:  # noqa: BLE001 - `detect` does not raise by contract; whatever goes wrong, the answer is "not known", never "ok"
            return "unknown"
        if state.enabled is None:
            return "unknown"
        if state.enabled is False or state.running is True:
            return "ok"
    return "not_running"


async def _verify_all(host: OpnsenseHost, written: list[dict]) -> dict[int, tuple[bool | None, list[str]]]:
    """Each written row read back (4 at a time, 60 s in all); a row not reached is None."""
    out: dict[int, tuple[bool | None, list[str]]] = {e["index"]: (None, ["not_checked"]) for e in written}
    gate = asyncio.Semaphore(VERIFY_PARALLEL)

    async def one(entry: dict) -> None:
        async with gate:
            expected = {**entry["before"], **entry["send"]} if entry["action"] == "set" else dict(entry["send"])
            out[entry["index"]] = await ncs._verify(host, entry["kind"], entry["action"], entry["uuid"], expected)

    tasks = [asyncio.ensure_future(one(e)) for e in written]
    if tasks:
        _done, pending = await asyncio.wait(tasks, timeout=VERIFY_DEADLINE)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
    return out


def _mismatch_key(host: OpnsenseHost) -> str:
    """Firewall and caller: somebody who keeps sending wrong tokens must not lock the others out of the same firewall."""
    return f"{host.id}:{(audit_service.context.get() or {}).get('user_id') or '-'}"


def _mismatch_wait(host: OpnsenseHost) -> int:
    """Seconds still to wait after a request with a wrong token from this caller for this firewall (0: none)."""
    at = _mismatch_at.get(_mismatch_key(host))
    if at is None:
        return 0
    left = MISMATCH_INTERVAL - (_wall_clock() - at)
    if left <= 0:
        _mismatch_at.pop(_mismatch_key(host), None)
        return 0
    return int(left) + 1


async def execute_leased(db: AsyncSession, host: OpnsenseHost, request: NetworkBatchExecute) -> dict:
    """``execute`` under the lease of the firewall: not while a blocklist apply of this firewall runs outside the policy lock (P2-18)."""
    async with ncs.network_lease(host):
        return await execute(db, host, request)


async def execute(db: AsyncSession, host: OpnsenseHost, request: NetworkBatchExecute) -> dict:
    """Runs to the end whatever the caller does (the router shields it). The caller holds the policy lock and has passed the approval gate.
    The time budget runs from here: planning, writing, applying and reading back share it."""
    t0 = _clock()
    wait = _mismatch_wait(host)
    if wait:       # the last call with a wrong token cost a whole fresh plan under the global lock: not again at once
        raise api_error(429, ErrorCode.NETWORK_BATCH_THROTTLED, wait=wait)
    await ensure_no_maintenance(db, [host])
    from app.services import network_undo_service      # here, not on top: that module reads this one
    await network_undo_service.check_marker(db, host, request.undo_of, items=[i.model_dump() for i in request.items])       # before the plan: a second click costs one query, not a fresh plan
    await flag_interrupted(host)
    try:
        plan = await asyncio.wait_for(build_plan(db, host, request, fresh=True), PLAN_DEADLINE)
    except asyncio.TimeoutError as exc:      # nothing is written yet: the batch simply does not start
        raise api_error(502, ErrorCode.NETWORK_BATCH_PLAN_TIMEOUT, host=host.name, seconds=PLAN_DEADLINE) from exc
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host.name) from exc
    public, rows = plan["public"], plan["rows"]
    if any(r["verdict"] == "error" for r in rows):
        raise api_error(409, ErrorCode.NETWORK_CHANGE_BLOCKED, reasons="row_error", rows=", ".join(str(r["index"]) for r in rows if r["verdict"] == "error"))
    if plan["token"] != request.preview_token:
        _mismatch_at[_mismatch_key(host)] = _wall_clock()
        raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    if public["blocks"]:
        raise api_error(409, ErrorCode.NETWORK_CHANGE_BLOCKED, reasons=", ".join(g["code"] for g in public["blocks"]),
                        rows=", ".join(str(i) for g in public["blocks"] for i in g["rows"]))
    writable = [r for r in rows if r["verdict"] in ("new", "change")]
    if not writable:
        raise api_error(409, ErrorCode.NETWORK_CHANGE_BLOCKED, reasons="nothing_to_change")
    now_codes = sorted({g["code"] for g in public["risks"]})
    if request.acknowledged_risks is not None:
        seen = sorted(set(request.acknowledged_risks))
        if seen != now_codes:
            ncs.release_guard_throttle(host)       # as the single change does: the forced read must not lock the next preview out for 10 s
            raise api_error(409, ErrorCode.NETWORK_ACK_STALE, seen=", ".join(seen), now=", ".join(now_codes) or "none")
    # With risks the client must say WHICH it confirmed (acknowledged_risks): a bare "acknowledge" confirms nothing it has seen.
    if now_codes and (not request.acknowledge or request.acknowledged_risks is None):
        raise api_error(409, ErrorCode.NETWORK_ACK_REQUIRED, reasons=", ".join(now_codes))

    batch_id = str(uuid_mod.uuid4())
    kinds_of = {service_of(r["kind"]): r["kind"] for r in writable}
    run: dict = {
        "batch_id": batch_id, "label": request.label, "source": request.source, "t0": t0, "written": [], "created": {}, "uuid_map": {},
        "batch_created": defaultdict(set), "adds_snapshot": plan["adds_snapshot"], "backup_id": None, "inflight": None, "current": None,
        "details": {"batch_id": batch_id, "source": request.source, "label": request.label, "comment": (request.comment or "")[:500],
                    "rows": len(rows), "writes": len(writable), "services": plan["services"], "token": plan["token"][:12],
                    "kinds": _counts(writable), "acknowledged": request.acknowledge,
                    "acknowledged_risks": sorted(set(request.acknowledged_risks)) if request.acknowledged_risks is not None else None,
                    "risks": now_codes, "deferred": request.defer_apply},
    }
    if request.undo_of:
        run["details"]["undo_of"] = request.undo_of
    try:
        run["backup_id"] = backup_store.save_snapshot(host.id, await opnsense_client.download_backup(host))
    except OpnsenseAPIError as exc:
        await _safe(_persist_batch(host, run, "aborted", "Backup vor der Änderung fehlgeschlagen"))
        raise api_error(502, ErrorCode.NETWORK_BACKUP_FAILED, host=host.name) from exc
    run["details"]["backup_id"] = run["backup_id"]
    await _persist_batch(host, run, "started")        # nothing is written yet: without this row the batch does not start (the error stands)
    started = _clock()

    try:
        failure = await _write_forward(host, run, writable)
    except Exception as exc:  # noqa: BLE001 - whatever went wrong between two writes: take back what is there, then say so
        log.error("batch %s: unexpected error while writing: %s", batch_id, type(exc).__name__)
        current = run["inflight"]
        at = run["current"] if run["current"] is not None else writable[0]["index"]
        failure = {"index": at, "reason": "internal",
                   "unknown": [{"index": current, "kind": rows[current]["kind"], "uuid": rows[current]["uuid"], "candidates": [], "what": "unknown"}]
                   if current is not None else []}
    if failure is not None:
        return await _fail(host, run, failure, started)

    if request.defer_apply:
        apply_state = {service: "deferred" for service in plan["services"]}        # saved, not applied: the apply is its own call (`apply_saved`)
    else:
        try:
            apply_state = await _apply(host, plan["services"], kinds_of)
        except Exception as exc:  # noqa: BLE001 - the apply may or may not have happened: uncertain, never "applied", and nothing is taken back
            log.error("batch %s: unexpected error while applying: %s", batch_id, type(exc).__name__)
            apply_state = {service: "failed" for service in plan["services"]}
    try:
        checks = await _verify_all(host, run["written"])
    except Exception as exc:  # noqa: BLE001
        log.error("batch %s: unexpected error while reading back: %s", batch_id, type(exc).__name__)
        checks = {e["index"]: (None, ["not_checked"]) for e in run["written"]}
    ncs.release_guard_throttle(host)       # H-2: a counter-change right after this one must be able to read the lease table again
    unverified = sorted(i for i, (ok, _m) in checks.items() if ok is not True)
    duration = int((_clock() - started) * 1000)
    uncertain = [s for s, state in apply_state.items() if state not in ("ok", "deferred")]
    rows_out = [{"index": e["index"], "kind": e["kind"], "action": e["action"], "uuid": e["uuid"], "verified": checks[e["index"]][0],
                 "mismatches": checks[e["index"]][1]} for e in run["written"]]
    for entry in run["written"]:
        ok, mismatches = checks[entry["index"]]
        status = "apply_uncertain" if uncertain else ("saved" if request.defer_apply else "applied") if ok else "unverified"
        await _safe(_persist_row(host, run, entry, status, None if ok else ", ".join(mismatches)[:500]))
    result = {"status": ("saved" if request.defer_apply else "applied") if not unverified else "unverified", "batch_id": batch_id, "backup_id": run["backup_id"],
              "created": {str(i): u for i, u in run["created"].items()}, "rows": rows_out, "apply": apply_state,
              "verified": not unverified, "unverified_rows": unverified, "duration_ms": duration}
    if uncertain:
        await _safe(_persist_batch(host, run, "apply_uncertain", None, apply=apply_state, unverified=unverified, duration_ms=duration))
        raise api_error(502, ErrorCode.NETWORK_APPLY_UNCERTAIN, host=host.name, batch_id=batch_id, backup_id=run["backup_id"], result={**result, "status": "apply_uncertain"})
    await _safe(_persist_batch(host, run, result["status"], None, apply=apply_state, unverified=unverified, duration_ms=duration))
    result["event_id"] = run.get("event_id")      # RV30: the entry the history shows for this batch (None when the audit write failed)
    return result


# ── The apply of a saved batch (1.45 K2) ─────────────────────────────────────────────────────────────────────────────────────────

def _refused_apply(reason: str) -> HTTPException:
    return api_error(409, ErrorCode.NETWORK_BATCH_APPLY_REFUSED, reason=reason)


async def apply_saved_leased(db: AsyncSession, host: OpnsenseHost, batch_id: str) -> dict:
    async with ncs.network_lease(host):
        return await apply_saved(db, host, batch_id)


async def apply_saved(db: AsyncSession, host: OpnsenseHost, batch_id: str) -> dict:
    """Puts a batch live that was SAVED (``defer_apply``): the reconfigure of each service the batch wrote to, then the service's status, as the end of a normal
    batch does. The rows were written, read back and approved at the save; this call carries no content and so no approval of its own (it is listed among the
    operations like the restart of a service). The caller holds the policy lock. Refused (409 NETWORK_BATCH_APPLY_REFUSED): no such batch of this firewall
    (``not_found``), one that was not saved or is applied already (``not_saved`` / ``already_applied``), one whose services are not Kea (``services``; the save refuses
    every other, this is the second look at what the history holds). The batch ends in the history as it would have: ``applied`` (the status of its rows too, so
    that it can be taken back), or ``apply_uncertain`` and the answer 502 when a service did not come up."""
    await ensure_no_maintenance(db, [host])
    events = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "network_batch", AuditEvent.host_id == str(host.id), AuditEvent.entity_id == batch_id)
                               .order_by(AuditEvent.created_at, AuditEvent.id))).all()
    if not events:
        raise _refused_apply("not_found")
    last = events[-1]
    if last.status in ("applied", "unverified"):
        raise _refused_apply("already_applied")
    saved = next((e for e in reversed(events) if e.status == "saved"), None)
    if last.status != "saved" or saved is None:
        raise _refused_apply("not_saved")
    details = dict(saved.details or {})
    services = [s for s in details.get("services") or [] if isinstance(s, str)]
    if not services or any(s != "kea" for s in services):
        raise _refused_apply("services")
    t0 = _clock()
    kinds_of = {s: next(k for k in sorted(BATCH_KINDS) if service_of(k) == s) for s in services}
    from app.services import network_undo_service      # here, not on top: that module reads this one
    rows = await network_undo_service._batch_rows(db, host, batch_id)
    apply_state = await _apply(host, services, kinds_of)
    ncs.release_guard_throttle(host)
    uncertain = [s for s, state in apply_state.items() if state != "ok"]
    duration = int((_clock() - t0) * 1000)
    end = "apply_uncertain" if uncertain else "applied"
    for event in rows:
        await _safe(audit_service.persist(kind="network", action=event.action, entity_id=event.entity_id, entity_name=event.entity_name, host_id=str(host.id),
                                          host_name=host.name, status=end if end == "apply_uncertain" or event.status == "saved" else event.status,
                                          message=event.message, details=event.details))
    await _safe(audit_service.persist(**_batch_audit(host, batch_id, saved.entity_name or "", str(details.get("source") or "api")), status=end, message=None,
                                      details={**details, "apply": apply_state, "applied_after_save": True, "duration_ms": duration}))
    if uncertain:
        raise api_error(502, ErrorCode.NETWORK_APPLY_UNCERTAIN, host=host.name, batch_id=batch_id, backup_id=details.get("backup_id"),
                        result={"status": end, "batch_id": batch_id, "apply": apply_state})
    return {"status": "applied", "batch_id": batch_id, "apply": apply_state, "duration_ms": duration}


def _counts(rows: list[dict]) -> dict:
    out: dict[str, int] = defaultdict(int)
    for r in rows:
        out[f"{r['kind']}.{r['action']}"] += 1
    return dict(out)


async def _fail(host: OpnsenseHost, run: dict, failure: dict, started: float) -> dict:
    """A write failed (or the time ran out): take back what was written, no apply, and answer 502 so an approval records the request as failed.
    Only codes and row numbers go into the audit row and the answer: the firewall's own words may carry values (they are not kept)."""
    try:
        status, steps, remaining = await _compensate(host, run, failure)
    except Exception as exc:  # noqa: BLE001 - taking back itself broke: everything written is reported as possibly still there
        log.error("batch %s: unexpected error while taking back: %s", run["batch_id"], type(exc).__name__)
        status, steps = "partial", []
        remaining = list(failure.get("unknown") or []) + [{"index": e["index"], "kind": e["kind"], "uuid": e["uuid"], "what": e["action"], "error": "error"}
                                                         for e in reversed(run["written"])]
    duration = int((_clock() - started) * 1000)
    reason = failure["reason"]
    compensation = [{k: s[k] for k in ("index", "action", "status", "restored_as")} for s in steps]
    extra = {"failed_index": failure["index"], "failure": {"code": reason}, "compensation": compensation,
             "remaining": [{k: r.get(k) for k in ("index", "kind", "uuid")} for r in remaining], "duration_ms": duration}
    await _safe(_persist_batch(host, run, status, None, **extra))
    result = {"status": status, "batch_id": run["batch_id"], "backup_id": run["backup_id"], "failed_index": failure["index"],
              "reason": reason, "compensation": compensation, "remaining": remaining}
    if status == "rolled_back":
        raise api_error(502, ErrorCode.NETWORK_BATCH_ROLLED_BACK, batch_id=run["batch_id"], failed_index=failure["index"], row=failure["index"] + 1, reason=reason,
                        backup_id=run["backup_id"], result=result)
    raise api_error(502, ErrorCode.NETWORK_BATCH_PARTIAL, batch_id=run["batch_id"], backup_id=run["backup_id"], count=len(remaining), remaining=remaining, result=result)
