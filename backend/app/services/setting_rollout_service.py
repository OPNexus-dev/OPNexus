"""Settings roll-out (1.47, A-13): put ONE setting (a tunable or a log target) on many firewalls, in waves, with a decision after each wave.

A roll-out is a ``FleetJob`` of the kind ``setting_rollout`` (services/fleet_job_runner.py carries it out). What is specific to settings is here:

* the CELL: what one firewall holds for the setting right now (``read_cell``), and from it the ACTION on that firewall (``plan_action``: add, set, del or none; the table of
  docs/PLAN-1.47-DESIGN-B5.md 3.6),
* the DRAFT (``create_draft``) and the PREVIEW (``preview_spec`` / ``preview_job``): per firewall the action, before and after, the type of a tunable, the HA role and the
  FULL preview of the single path (``network_change_service.preview``: protection list, HA receiver lock, risks), plus the waves,
* the STEP on one firewall (``step``): look again, compare with what the draft froze, write through ``network_change_service.execute`` (backup before, health check of a
  runtime tunable with its own immediate rollback, audit), then wait for the decision,
* the DECISION after a wave (``confirm``, ``revert``) and the deadline sweeper (``sweep_expired``): not confirmed in time, the wave is taken back,
* the way back after the job is over (``undo_draft``: a NEW draft with the opposite action, which has its own preview, acknowledgement and approval).

Everything a step writes goes through the single path, so every protection rule of it holds here too. The wave's firewalls that were written stay as they are until a person
confirms or reverts, or the deadline passes; a firewall that did not end well stops the job, nothing is repeated by the runner itself. This module never reboots a firewall.
"""
from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.fleet_job import FleetJob, FleetJobItem
from app.models.host import OpnsenseHost
from app.services import audit_service, ha_sync_service, network_change_service as ncs, network_kinds_dhcp, opnsense_client, plugin_inventory_service as inventory
from app.services import fleet_job_runner as runner
from app.services import plugin_job_service, syslog_guard, tunable_guard
from app.services.approval_fingerprints import digest
from app.services.deploy_lease import resource_lease
from app.services.network_kinds_core import flatten, risk
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError
from app.services.guarded_change import gate as guarded_change_gate

logger = logging.getLogger(__name__)

KIND = "setting_rollout"
SETTING_KINDS = ("tunable", "syslog_destination")
MODES = ("apply", "remove", "undo")
SYNC_ITEM = ncs.SYSTEM_SYNC_ITEM
DEFAULT_CONFIRM_MINUTES = 10
MAX_CONFIRM_MINUTES = 60
MAX_HOSTS = runner.MAX_HOSTS
# The fields a desired value may hold (the single form's, ``lib/networkKinds/core.ts``); a log target's certificate is never among them.
DESIRED_FIELDS = {"tunable": {"tunable", "value", "descr"}, "syslog_destination": set(ncs.FIELDS["syslog_destination"])}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _text(value) -> str:
    return "" if value is None else str(value).strip()


# ── the cell: what one firewall holds for the setting ──────────────────────────────────────────────────────────

@dataclass
class Cell:
    host: OpnsenseHost
    status: str = "unknown"          # ok | disabled | api_missing | forbidden | unreadable
    uuid: str | None = None          # the firewall's OWN row (a built-in tunable has none)
    before: dict = field(default_factory=dict)       # the fields of the own row, as the single path reads them (nothing for a firewall without one)
    default: str | None = None       # tunable: the built-in value
    type: str | None = None          # tunable: w (runtime) | t (boot)
    ambiguous: int = 0               # log target: how many rows hold the key (more than one cannot be told apart)


def key_of(kind: str, fields: dict) -> str:
    return _text(fields.get("tunable")) if kind == "tunable" else syslog_guard.key_text(fields)


async def _read_before(host: OpnsenseHost, kind: str, row_uuid: str) -> dict:
    node = await opnsense_client.get_network_item(host, kind, row_uuid)
    keep = network_kinds_dhcp.kept_fields(kind, ncs.FIELDS[kind])
    return {k: v for k, v in flatten(kind, node or {}).items() if k in keep}


async def read_cell(host: OpnsenseHost, kind: str, key: str) -> Cell:
    """The firewall's own row for the setting and its built-in value. Never raises for a firewall that cannot answer: the status says why."""
    if not host.enabled:
        return Cell(host, "disabled")
    try:
        if kind == "tunable":
            state = await tunable_guard.read(host)
            if state["status"] != "ok":
                return Cell(host, state["status"])
            row = state["rows"].get(key)
            if row is None:
                return Cell(host, "ok")
            if row.get("_own"):
                return Cell(host, "ok", uuid=str(row["uuid"]), before=await _read_before(host, kind, str(row["uuid"])), default=_text(row.get("default_value")) or None,
                            type=_text(row.get("type")).lower() or None)
            return Cell(host, "ok", default=_text(row.get("default_value")) or _text(row.get("value")) or None, type=_text(row.get("type")).lower() or None)
        state = await syslog_guard.read(host)
        if state["status"] != "ok":
            return Cell(host, state["status"])
        rows = [r for r in state["rows"] if syslog_guard.key_text(r) == key]
        if not rows:
            return Cell(host, "ok")
        if len(rows) > 1:
            return Cell(host, "ok", ambiguous=len(rows))
        return Cell(host, "ok", uuid=str(rows[0]["uuid"]), before=await _read_before(host, kind, str(rows[0]["uuid"])))
    except OpnsenseForbiddenError:
        return Cell(host, "forbidden")
    except OpnsenseAPIError:
        return Cell(host, "unreadable")


def _norm(name: str, value) -> str:
    text = _text(value)
    return text or "514" if name == "port" else text      # an empty log target port is 514


def _equal(wanted: dict, held: dict) -> bool:
    return all(_norm(k, held.get(k)) == _norm(k, v) for k, v in wanted.items())


def goal_reached(kind: str, action: str, send: dict, cell: Cell) -> bool:
    """Does the firewall already hold what ``action`` with ``send`` would make of it?"""
    if action == "del":
        return cell.uuid is None
    if action in ("add", "set"):
        if cell.uuid is not None:
            return _equal(send, cell.before)
        return kind == "tunable" and cell.default is not None and cell.default == _text(send.get("value")) and action == "add"
    return True


def plan_action(kind: str, mode: str, desired: dict, cell: Cell) -> tuple[str, str | None, dict]:
    """(action, uuid of the row, the fields to send) for one firewall: the table of the design 3.6."""
    own = cell.uuid is not None
    if mode == "remove":
        return ("del", cell.uuid, {}) if own else ("none", None, {})
    send = {k: _text(v) for k, v in desired.items()}
    if own:
        return ("none", cell.uuid, {}) if _equal(send, cell.before) else ("set", cell.uuid, send)
    if kind == "tunable" and cell.default is not None and cell.default == send.get("value"):
        return "none", None, {}
    return "add", None, send


# ── the specification ──────────────────────────────────────────────────────────────────────────────────────────

def _invalid(field_name: str):
    return api_error(422, ErrorCode.SETTING_ROLLOUT_INVALID, field=field_name)


def check_target(kind: str, mode: str, key: str, desired: dict | None) -> dict:
    """Checks kind, mode, key and the desired fields (the same checks as the single form) and returns the clean desired fields ({} for a removal)."""
    if kind not in SETTING_KINDS:
        raise _invalid("kind")
    if mode not in ("apply", "remove"):
        raise _invalid("mode")
    key = _text(key)
    if not key or len(key) > 200:
        raise _invalid("key")
    if mode == "remove":
        if kind == "syslog_destination" and key.count("|") != 2:
            raise _invalid("key")
        return {}
    desired = desired or {}
    if not set(desired) <= DESIRED_FIELDS[kind]:
        raise _invalid("desired")
    clean = ncs.validate_fields(kind, desired)
    network_kinds_dhcp.check_required(kind, "add", clean)
    if kind == "tunable" and not clean.get("value", "").strip():
        raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field="value")
    if kind == "syslog_destination" and not clean.get("hostname"):
        raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field="hostname")
    if key_of(kind, clean) != key:
        raise _invalid("key")
    return clean


async def reference_desired(db: AsyncSession, kind: str, reference_id: uuid.UUID, key: str) -> dict:
    """The desired fields read from the reference firewall's own row (a tunable without one: its built-in value). 422 SETTING_REFERENCE_MISSING when it has none."""
    host = await db.get(OpnsenseHost, reference_id)
    if host is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    cell = await read_cell(host, kind, key)
    if cell.status != "ok":
        raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host.name)
    if cell.uuid is not None:
        wanted = DESIRED_FIELDS[kind]
        out = {k: v for k, v in cell.before.items() if k in wanted}
        if kind == "tunable" and not _text(out.get("descr")):
            out.pop("descr", None)
        return out
    if kind == "tunable" and cell.default is not None:
        return {"tunable": key, "value": cell.default}
    raise api_error(422, ErrorCode.SETTING_REFERENCE_MISSING, host=host.name, key=key[:120])


def clean_options(options: dict | None, host_ids: list[uuid.UUID]) -> dict:
    options = options or {}
    canary = options.get("canary_host_id")
    if canary not in (None, ""):
        try:
            canary_id = uuid.UUID(str(canary))
        except ValueError:
            raise _invalid("canary_host_id") from None
        if canary_id not in host_ids:
            raise _invalid("canary_host_id")
        canary = str(canary_id)
    else:
        canary = None
    size = options.get("wave_size")
    if size not in (None, "") and (isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= MAX_HOSTS):
        raise _invalid("wave_size")
    minutes = options.get("confirm_minutes", DEFAULT_CONFIRM_MINUTES)
    if minutes in (None, ""):
        minutes = DEFAULT_CONFIRM_MINUTES
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not 1 <= minutes <= MAX_CONFIRM_MINUTES:
        raise _invalid("confirm_minutes")
    return {"canary_host_id": canary, "wave_size": size or None, "confirm_minutes": minutes, "pause_after_wave": False}


async def load_hosts(db: AsyncSession, host_ids: list[uuid.UUID]) -> list[OpnsenseHost]:
    if not host_ids or len(host_ids) != len(set(host_ids)) or len(host_ids) > MAX_HOSTS:
        raise _invalid("host_ids")
    found = {h.id: h for h in (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.id.in_(host_ids)))).all()}
    if len(found) != len(host_ids):
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return [found[i] for i in host_ids]


async def _cells(hosts: list[OpnsenseHost], kind: str, key: str) -> dict[uuid.UUID, Cell]:
    results = await inventory.gather_limited(hosts, lambda h: read_cell(h, kind, key))
    return {c.host.id: c for c in results}


async def _sync_roles(db: AsyncSession, hosts: list[OpnsenseHost], kind: str) -> dict[uuid.UUID, ha_sync_service.SyncRole]:
    item = SYNC_ITEM[kind]
    out = {}
    for host in hosts:
        out[host.id] = await ha_sync_service.sync_role(db, host, item) if host.cluster_name else ha_sync_service.SyncRole("none")
    return out


def _order(hosts: list[OpnsenseHost], sync: dict, options: dict) -> list[tuple[OpnsenseHost, int, int]]:
    """(firewall, wave, position). The nodes of a pair stay together, the source of the config sync BEFORE its receiver (so a sync in between copies nothing old back); the
    canary (with its partner) is wave 0 alone and the rest follows in waves of ``wave_size``. ``plan_order`` ranks BACKUP before MASTER: the source plays the first."""
    pseudo = {h.id: ("BACKUP" if sync[h.id].role == "source" else "MASTER" if sync[h.id].role == "receiver" else None) for h in hosts}
    return plugin_job_service.plan_order(hosts, pseudo, options)


def _default_canary(placed_hosts: list[OpnsenseHost], actions: dict, sync: dict) -> uuid.UUID | None:
    """The first firewall (by name) where something changes and that is not the receiver of a sync: a receiver cannot be written before its source."""
    for host in sorted(placed_hosts, key=lambda h: h.name.casefold()):
        if actions[host.id][0] != "none" and sync[host.id].role != "receiver":
            return host.id
    return None


def _view_fields(fields: dict | None) -> dict:
    return {k: _text(v) for k, v in (fields or {}).items()}


# ── the draft ──────────────────────────────────────────────────────────────────────────────────────────────────

def rollout_fingerprint(job: FleetJob, items: list[FleetJobItem]) -> str:
    """What the job is about in one hash: kind, subject, the options that shape the run and, per firewall, action, place, row, the state it was frozen against and what is sent."""
    options = {k: job.options.get(k) for k in ("canary_host_id", "wave_size", "confirm_minutes")}
    return digest(job.kind, job.subject, options, sorted(
        (str(i.host_id), i.action, i.wave, i.position, i.target_uuid, digest(i.expected_before or {}), digest((i.after or {}).get("send") or {})) for i in items))


async def create_draft(db: AsyncSession, *, kind: str, key: str, mode: str, desired: dict | None, reference_id: uuid.UUID | None, host_ids: list[uuid.UUID], options: dict | None,
                       actor: str, actor_id: uuid.UUID | None) -> FleetJob:
    """A draft: freezes what is to be done on which firewall. Nothing is written to a firewall. Firewalls where nothing changes are left out."""
    key = _text(key)
    source: dict
    if mode == "apply" and reference_id is not None:
        desired = await reference_desired(db, kind, reference_id, key)
        reference = await db.get(OpnsenseHost, reference_id)
        source = {"type": "reference", "host_id": str(reference_id), "host_name": reference.name if reference else ""}
    else:
        source = {"type": "typed"}
    clean = check_target(kind, mode, key, desired)
    hosts = await load_hosts(db, host_ids)
    options = clean_options(options, host_ids)
    cells = await _cells(hosts, kind, key)
    for cell in cells.values():
        if cell.status != "ok" or cell.ambiguous:
            raise api_error(409, ErrorCode.NETWORK_CHANGE_BLOCKED, reasons=_cell_block(kind, cell)["code"])
    actions = {h.id: plan_action(kind, mode, clean, cells[h.id]) for h in hosts}
    changing = [h for h in hosts if actions[h.id][0] != "none"]
    if not changing:
        raise api_error(409, ErrorCode.NETWORK_CHANGE_BLOCKED, reasons="nothing_to_change")
    sync = await _sync_roles(db, changing, kind)
    if not options["canary_host_id"]:
        canary = _default_canary(changing, actions, sync)
        options["canary_host_id"] = str(canary) if canary else None
    elif uuid.UUID(options["canary_host_id"]) not in {h.id for h in changing}:
        # the chosen test firewall is already as wanted and left out: the next valid one takes its place (the preview said so), no error
        canary = _default_canary(changing, actions, sync)
        options["canary_host_id"] = str(canary) if canary else None
    placed = _order(changing, sync, options)
    if len({wave for _, wave, _ in placed}) > runner.MAX_WAVES:
        raise _invalid("wave_size")
    subject = {"kind": kind, "key": key, "mode": mode, "desired": clean, "source": source, "host_count": len(placed),
               "skipped_unchanged": sorted(h.name for h in hosts if actions[h.id][0] == "none")}
    job = FleetJob(kind=KIND, subject=subject, status="draft", options=options, acknowledged_risks=[], created_by=actor[:150], created_by_id=actor_id)
    db.add(job)
    await db.flush()
    items = []
    for host, wave, position in placed:
        action, row_uuid, send = actions[host.id]
        cell = cells[host.id]
        item = FleetJobItem(job_id=job.id, host_id=host.id, host_name=host.name, wave=wave, position=position, action=action, target_uuid=row_uuid,
                            expected_before=_view_fields(cell.before) if cell.uuid else {}, status="queued", result={}, before={}, after={"send": send})
        db.add(item)
        items.append(item)
    await db.flush()
    job.fingerprint = rollout_fingerprint(job, items)
    await db.commit()
    await runner.audit(job, "create", "success", hosts=[i.host_name for i in items], wave_count=len({i.wave for i in items}), mode=mode, setting_kind=kind)
    return job


def _cell_block(kind: str, cell: Cell) -> dict:
    name = cell.host.name
    if cell.status == "disabled":
        return risk("setting_host_disabled", host=name)
    if cell.status == "api_missing":
        return risk("tunable_api_missing" if kind == "tunable" else "syslog_api_missing", host=name)
    if cell.status == "forbidden":
        return risk("setting_forbidden", host=name)
    if cell.ambiguous:
        return risk("syslog_key_ambiguous", host=name, count=cell.ambiguous)
    return risk("setting_unreadable", host=name)


# ── the preview ────────────────────────────────────────────────────────────────────────────────────────────────

async def _row_plan(db: AsyncSession, host: OpnsenseHost, kind: str, action: str, row_uuid: str | None, send: dict, written_too: frozenset[str]) -> dict:
    """The full preview of the single path for one firewall: blocks, risks and warnings (with the firewall's name), the token, the type of a tunable, the reboot hint."""
    try:
        plan = await ncs.preview(db, host, kind, action, row_uuid, send, written_too=written_too)
    except HTTPException as exc:
        code = (exc.detail or {}).get("code") if isinstance(exc.detail, dict) else None
        return {"blocks": [risk("setting_item_error", host=host.name, code=str(code or exc.status_code))], "risks": [], "warnings": [], "token": None, "reboot_needed": False}
    except OpnsenseAPIError:
        return {"blocks": [risk("setting_unreadable", host=host.name)], "risks": [], "warnings": [], "token": None, "reboot_needed": False}
    return {"blocks": plan["blocks"], "risks": plan["risks"], "warnings": plan["warnings"], "token": plan["token"], "reboot_needed": bool(plan.get("reboot_needed")),
            "can_execute": plan["can_execute"]}


async def _build_preview(db: AsyncSession, *, kind: str, key: str, mode: str, desired: dict, options: dict, subject: dict,
                         rows_in: list[dict], exclude_job: uuid.UUID | None, all_names: set[str] | None = None) -> dict:
    """``rows_in``: per firewall {host, wave, position, action, uuid, send, expected_before | None (a preview of a draft: compare)}."""
    hosts = [r["host"] for r in rows_in]
    cells = await _cells(hosts, kind, key)
    sync = await _sync_roles(db, hosts, kind) if hosts else {}
    names = {h.id: h.name for h in hosts}
    every = all_names if all_names is not None else set(names.values())      # the firewalls the whole job writes (a finished one too: its sync may have copied the value)
    blocks: list[dict] = []
    risks: list[dict] = []
    warnings: list[dict] = []
    rows = []
    for r in rows_in:
        host, cell = r["host"], cells[r["host"].id]
        action, row_uuid, send = r["action"], r["uuid"], r["send"]
        role = sync[host.id]
        written_too = frozenset(n for n in every if n != host.name)
        row_blocks: list[dict] = []
        changed = False
        if cell.status != "ok" or cell.ambiguous:
            row_blocks.append(_cell_block(kind, cell))
        else:
            busy = await plugin_job_service.busy_reason(db, host, exclude_job)
            if busy:
                row_blocks.append(risk("setting_host_busy", host=host.name, what=busy))
            if r.get("expected_before") is not None:
                state_same = (cell.uuid == r["uuid"]) and (_view_fields(cell.before) == r["expected_before"] if cell.uuid else True)
                changed = not state_same and not goal_reached(kind, action, send, cell)
                if changed:
                    row_blocks.append(risk("changed_since_preview", host=host.name))
        plan = {"blocks": [], "risks": [], "warnings": [], "token": None, "reboot_needed": False}
        if not row_blocks and action != "none":
            plan = await _row_plan(db, host, kind, action, row_uuid, send, written_too)
        row_blocks += plan["blocks"]
        # "The same change may be needed on <partner>": not when the partner is part of this roll-out (it gets the change here)
        plan["warnings"] = [w for w in plan["warnings"] if not (w["code"] == "cluster_peers_setting" and _names_in(w, every))]
        for target, found in ((blocks, row_blocks), (risks, plan["risks"]), (warnings, plan["warnings"])):
            target.extend({**item, "host": host.name} for item in found)
        before_fields = _view_fields(cell.before) if cell.uuid else None
        rows.append({
            "host_id": str(host.id), "host_name": host.name, "cluster_name": host.cluster_name, "wave": r["wave"], "position": r["position"],
            "action": action, "change": action != "none", "uuid": row_uuid, "status": cell.status, "type": cell.type, "default": cell.default,
            "sync_role": role.role, "sync_source": role.source_host, "before": before_fields, "send": _view_fields(send), "reboot_needed": plan["reboot_needed"],
            "changed_since_preview": changed, "blocks": [b["code"] for b in row_blocks], "token": plan["token"],
        })
    waves: dict[int, list[str]] = {}
    for row in rows:
        waves.setdefault(row["wave"], []).append(row["host_id"])
    token = digest(kind, key, mode, desired, options.get("confirm_minutes"),
                   sorted((r["host_id"], r["action"], r["uuid"], digest(r["before"]), digest(r["send"]), r["wave"], r["position"], r["token"]) for r in rows))
    codes = sorted({r["code"] for r in risks})
    return {"token": token, "kind": kind, "key": key, "mode": mode, "desired": desired, "rows": rows, "waves": [waves[w] for w in sorted(waves)], "options": options,
            "blocks": _unique(blocks), "risks": _unique(risks), "warnings": _unique(warnings),
            "can_execute": not blocks and any(r["change"] for r in rows),
            "requires_acknowledgement": bool(risks), "acknowledge": codes, "boot_tunable": any(r["type"] == "t" for r in rows if r["change"]) and kind == "tunable",
            "source": subject.get("source")}


def _names_in(warning: dict, names: set[str]) -> bool:
    """True when every firewall a cluster-peer warning names is among ``names`` (the firewalls of the roll-out)."""
    listed = [n.strip() for n in str((warning.get("params") or {}).get("hosts") or "").split(",") if n.strip()]
    return bool(listed) and all(n in names for n in listed)


def _unique(items: list[dict]) -> list[dict]:
    seen, out = set(), []
    for item in items:
        marker = digest(item)
        if marker not in seen:
            seen.add(marker)
            out.append(item)
    return out


async def preview_spec(db: AsyncSession, *, kind: str, key: str, mode: str, desired: dict | None, reference_id: uuid.UUID | None, hosts: list[OpnsenseHost],
                       options: dict | None) -> dict:
    """The preview of a roll-out that is not saved: what each firewall would get, with the preview of the single path per firewall. Reads only."""
    key = _text(key)
    source: dict = {"type": "typed"}
    if mode == "apply" and reference_id is not None:
        desired = await reference_desired(db, kind, reference_id, key)
        reference = await db.get(OpnsenseHost, reference_id)
        source = {"type": "reference", "host_id": str(reference_id), "host_name": reference.name if reference else ""}
    clean = check_target(kind, mode, key, desired)
    options = clean_options(options, [h.id for h in hosts])
    cells = await _cells(hosts, kind, key)
    actions = {h.id: plan_action(kind, mode, clean, cells[h.id]) if cells[h.id].status == "ok" and not cells[h.id].ambiguous else ("none", None, {}) for h in hosts}
    sync = await _sync_roles(db, hosts, kind)
    # a firewall that cannot be judged (no API, no right, unreadable, switched off) stays in the list: it shows its block, it is never quietly left out
    unjudged = {h.id for h in hosts if cells[h.id].status != "ok" or cells[h.id].ambiguous}
    changing = [h for h in hosts if actions[h.id][0] != "none" or h.id in unjudged] or list(hosts)
    if not options["canary_host_id"] or uuid.UUID(options["canary_host_id"]) not in {h.id for h in changing}:
        # none chosen, or the chosen one is already as wanted and left out: the first valid one (the dialog names the swap)
        canary = _default_canary([h for h in changing if h.id not in unjudged] or changing, actions, sync)
        options["canary_host_id"] = str(canary) if canary else None
    placed = _order(changing, sync, options)
    rows_in = [{"host": h, "wave": w, "position": p, "action": actions[h.id][0], "uuid": actions[h.id][1], "send": actions[h.id][2], "expected_before": None} for h, w, p in placed]
    plan = await _build_preview(db, kind=kind, key=key, mode=mode, desired=clean, options=options, subject={"source": source}, rows_in=rows_in, exclude_job=None)
    plan["skipped_unchanged"] = sorted(h.name for h in hosts if h not in changing)
    return plan


async def preview_job(db: AsyncSession, job: FleetJob) -> dict:
    """The preview of a saved job against the state of the firewalls NOW: a firewall that differs from what the draft froze is a block (``changed_since_preview``)."""
    items = await runner.items_of(db, job.id)
    hosts = {i.host_id: await db.get(OpnsenseHost, i.host_id) for i in items if i.host_id}
    if len(hosts) != len(items) or any(h is None for h in hosts.values()):
        raise api_error(409, ErrorCode.SETTING_ROLLOUT_STATE, state="host_gone")
    rows_in = [{"host": hosts[i.host_id], "wave": i.wave, "position": i.position, "action": i.action, "uuid": i.target_uuid, "send": (i.after or {}).get("send") or {},
                "expected_before": i.expected_before or {}} for i in items if i.status in ("queued", "waiting", "running", "verifying", "blocked", "failed", "not_started", "unclear")]
    s = job.subject
    return await _build_preview(db, kind=s["kind"], key=s["key"], mode=s["mode"], desired=s.get("desired") or {}, options=job.options, subject=s, rows_in=rows_in, exclude_job=job.id,
                                 all_names={i.host_name for i in items})


async def rows_view(db: AsyncSession, kind: str, key: str, hosts: list[OpnsenseHost]) -> dict:
    """The live cells of one matrix row for the given firewalls (own row, built-in value, type, HA role). Reads only."""
    if kind not in SETTING_KINDS:
        raise _invalid("kind")
    key = _text(key)
    if not key:
        raise _invalid("key")
    cells = await _cells(hosts, kind, key)
    sync = await _sync_roles(db, hosts, kind) if hosts else {}
    return {"kind": kind, "key": key, "rows": [
        {"host_id": str(h.id), "host_name": h.name, "cluster_name": h.cluster_name, "status": cells[h.id].status, "present": cells[h.id].uuid is not None,
         "ambiguous": cells[h.id].ambiguous, "fields": _view_fields(cells[h.id].before) if cells[h.id].uuid else {}, "default": cells[h.id].default, "type": cells[h.id].type,
         "sync_role": sync[h.id].role, "sync_source": sync[h.id].source_host} for h in hosts]}


# ── start, cancel, resume, delete ──────────────────────────────────────────────────────────────────────────────

async def load_job(db: AsyncSession, job_id: uuid.UUID) -> FleetJob:
    job = await db.get(FleetJob, job_id)
    if job is None or job.kind != KIND:
        raise api_error(404, ErrorCode.SETTING_ROLLOUT_NOT_FOUND)
    return job


async def start_job(db: AsyncSession, job: FleetJob, *, actor: str, actor_id: uuid.UUID | None, preview_token: str, acknowledged_risks: list[str] | None) -> FleetJob:
    """Checks everything again under the caller's lock and sets the job running. Nothing is written to a firewall here (the runner does that, one step per round)."""
    if job.status != "draft":
        raise api_error(409, ErrorCode.SETTING_ROLLOUT_STATE, state=job.status)
    items = await runner.items_of(db, job.id)
    if rollout_fingerprint(job, items) != job.fingerprint:
        raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    busy = await runner.hosts_in_other_jobs(db, [i.host_id for i in items], job.id)
    if busy:
        raise api_error(409, ErrorCode.SETTING_ROLLOUT_HOST_BUSY, hosts=", ".join(busy))
    try:
        plan = await preview_job(db, job)
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=job.subject.get("key", "")) from exc
    if any(r["changed_since_preview"] for r in plan["rows"]):
        raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    if plan["token"] != preview_token:
        raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    if plan["blocks"]:
        raise api_error(409, ErrorCode.NETWORK_CHANGE_BLOCKED, reasons=", ".join(sorted({b["code"] for b in plan["blocks"]})))
    if not plan["can_execute"]:
        raise api_error(409, ErrorCode.NETWORK_CHANGE_BLOCKED, reasons="nothing_to_change")
    seen, now = sorted(set(acknowledged_risks or [])), plan["acknowledge"]
    if now and not acknowledged_risks:
        raise api_error(409, ErrorCode.NETWORK_ACK_REQUIRED, reasons=", ".join(now))
    if seen != now:
        raise api_error(409, ErrorCode.NETWORK_ACK_STALE, seen=", ".join(seen) or "none", now=", ".join(now) or "none")
    job.status, job.acknowledged_risks, job.started_by, job.started_by_id, job.started_at = "running", now, actor[:150], actor_id, _now()
    job.current_wave, job.pause_reason, job.pause_detail, job.step_at = 0, None, None, None
    job.revision += 1
    await db.commit()
    runner.wake()
    await runner.audit(job, "start", "started", hosts=[i.host_name for i in items], acknowledged=now)
    return job


async def cancel_job(db: AsyncSession, job: FleetJob) -> FleetJob:
    """Stops the job. Never writes. What was written and not yet decided STAYS (the person chose to cancel, not to revert): the next round marks it ``confirmed``."""
    if job.status in ("running", "paused", "awaiting_confirm", "draft"):
        return await runner.cancel(db, job)
    raise api_error(409, ErrorCode.SETTING_ROLLOUT_STATE, state=job.status)


async def resume(db: AsyncSession, job: FleetJob) -> FleetJob:
    """A paused job goes on (the firewall that did not end well is tried again: every step reads it first). Refused when a way back failed: the item would be written again."""
    if job.status != "paused" or job.pause_reason == "cancel_requested":
        raise api_error(409, ErrorCode.SETTING_ROLLOUT_STATE, state=job.status)
    items = await runner.items_of(db, job.id)
    if any(i.status == "revert_failed" for i in items):
        raise api_error(409, ErrorCode.SETTING_ROLLOUT_STATE, state="revert_failed")
    if any(i.status in runner.ATTENTION and _maybe_written(i) for i in items):
        # the value is (or may be) on the firewall: a step that finds the goal there would call it "unchanged" and the roll-out would go on to the next firewalls with a
        # value nobody confirmed or took back. The person looks at the firewall and cancels (1.47 review H2).
        raise api_error(409, ErrorCode.SETTING_ROLLOUT_STATE, state="written")
    if rollout_fingerprint(job, items) != job.fingerprint:
        raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    again = await runner.resume_job(db, job)
    await db.commit()
    runner.wake()
    await runner.audit(job, "resume", "resumed", hosts=[i.host_name for i in again])
    return job


async def delete_draft(db: AsyncSession, job: FleetJob) -> None:
    if job.status != "draft":
        raise api_error(409, ErrorCode.SETTING_ROLLOUT_STATE, state=job.status)
    await db.delete(job)
    await db.commit()


# ── the step on one firewall ───────────────────────────────────────────────────────────────────────────────────

def _code_of(exc: HTTPException) -> str:
    detail = exc.detail if isinstance(exc.detail, dict) else {}
    return str(detail.get("code") or exc.status_code)


def _params_of(exc: HTTPException) -> dict:
    detail = exc.detail if isinstance(exc.detail, dict) else {}
    params = detail.get("params")
    return {k: v for k, v in (params if isinstance(params, dict) else {}).items() if k in ("reasons", "seen", "now", "host", "name", "old", "action", "backup_id")}


def _maybe_written(item: FleetJobItem) -> bool:
    """The write went out or may have (``after.written`` True, or None = not known after a cut-off); an item that never reached the firewall has no such key or False."""
    after = item.after or {}
    return "written" in after and after["written"] is not False


def _stop(item: FleetJobItem, status: str, code: str, **params) -> None:
    runner.finish_item(item, status, code, **{k: (str(v)[:300] if isinstance(v, str) else v) for k, v in params.items()})


async def step(db: AsyncSession, job: FleetJob, item: FleetJobItem) -> None:
    """One firewall: look again, compare with what the draft froze, write through the single path, then wait for the decision of the wave."""
    if item.status == "running":
        return          # cut off in the middle of a write: the runner turns it into "unclear" after INTERRUPTED_AFTER; nothing is repeated here
    subject = job.subject
    kind, key = subject["kind"], subject["key"]
    host = await db.get(OpnsenseHost, item.host_id) if item.host_id else None
    if host is None or not host.enabled:
        _stop(item, "blocked", "host_unavailable")
        await db.commit()
        await runner.audit(job, "item", "blocked", item=item, code="host_unavailable")
        return
    busy = await plugin_job_service.busy_reason(db, host, job.id)
    if busy:
        _stop(item, "blocked", "host_busy", what=busy)
        await db.commit()
        await runner.audit(job, "item", "blocked", item=item, code="host_busy", what=busy)
        return
    cell = await read_cell(host, kind, key)
    if cell.status != "ok" or cell.ambiguous:
        code = _cell_block(kind, cell)["code"]
        _stop(item, "blocked", code)
        await db.commit()
        await runner.audit(job, "item", "blocked", item=item, code=code)
        return
    send = (item.after or {}).get("send") or {}
    frozen_same = cell.uuid == item.target_uuid and (_view_fields(cell.before) == (item.expected_before or {}) if cell.uuid else True)
    if item.action != "none" and _maybe_written(item) and goal_reached(kind, item.action, send, cell):
        # OUR write (or one that may have been ours) is what makes the goal true: never "unchanged", it needs a person (it was neither confirmed nor taken back)
        _stop(item, "unclear", "apply_uncertain")
        await db.commit()
        await runner.audit(job, "item", "unclear", item=item, code="apply_uncertain")
        return
    if item.action == "none" or (not frozen_same and goal_reached(kind, item.action, send, cell)):
        # the goal is already there (the sync of the source copied it, or someone did it by hand): nothing to write
        item.before = {"uuid": cell.uuid, "fields": _view_fields(cell.before)}
        _stop(item, "unchanged", "already_there")
        await db.commit()
        await runner.audit(job, "item", "unchanged", item=item, code="already_there")
        return
    if not frozen_same:
        _stop(item, "blocked", "changed_since_preview")
        await db.commit()
        await runner.audit(job, "item", "blocked", item=item, code="changed_since_preview")
        return
    written_too = frozenset(i.host_name for i in await runner.items_of(db, job.id) if i.host_id != item.host_id)
    try:
        plan = await ncs.preview(db, host, kind, item.action, item.target_uuid, send, fresh=True, written_too=written_too)
    except HTTPException as exc:
        _stop(item, "blocked", "preview_refused", error=_code_of(exc))
        await db.commit()
        await runner.audit(job, "item", "blocked", item=item, code="preview_refused", error=_code_of(exc))
        return
    except OpnsenseAPIError:
        _stop(item, "failed", "unreadable")
        await db.commit()
        await runner.audit(job, "item", "failed", item=item, code="unreadable")
        return
    codes = sorted({r["code"] for r in plan["risks"]})
    if plan["blocks"]:
        _stop(item, "blocked", "blocked_by_preview", reasons=", ".join(b["code"] for b in plan["blocks"]))
        await db.commit()
        await runner.audit(job, "item", "blocked", item=item, code="blocked_by_preview", reasons=[b["code"] for b in plan["blocks"]])
        return
    if set(codes) - set(job.acknowledged_risks or []):
        _stop(item, "blocked", "ack_stale", now=", ".join(codes), seen=", ".join(sorted(job.acknowledged_risks or [])) or "none")
        await db.commit()
        await runner.audit(job, "item", "blocked", item=item, code="ack_stale", now=codes)
        return
    # from here on the firewall may change: mark the item and commit, so a cut-off step is never repeated
    item.status, item.phase, item.phase_since, item.started_at = "running", "consume", _now(), item.started_at or _now()
    item.before = {"uuid": cell.uuid, "fields": _view_fields(cell.before)}
    await db.commit()
    try:
        result = await ncs.execute(db, host, kind, item.action, item.target_uuid, send, plan["token"], True, acknowledged_risks=codes, written_too=written_too)
    except HTTPException as exc:
        await _after_error(db, job, item, exc)
        return
    after = {**(item.after or {}), "written": True, "uuid": result.get("uuid") or item.target_uuid, "health": result.get("health"), "reboot_needed": bool(result.get("reboot_needed")),
             "type": cell.type, "backup_id": result.get("backup_id")}
    item.after = after
    item.phase, item.phase_since = None, _now()
    if not result.get("verified"):
        _stop(item, "failed", "unverified", fields=", ".join(result.get("mismatches") or [])[:200])
        item.after = after
        await db.commit()
        await runner.audit(job, "item", "failed", item=item, code="unverified", before=item.before, after=after)
        return
    item.status, item.finished_at = "pending_confirm", None
    item.result = {**(item.result or {}), "code": "written", "params": {"reboot_needed": after["reboot_needed"]}}
    item.revert_deadline = _now() + timedelta(minutes=int(job.options.get("confirm_minutes") or DEFAULT_CONFIRM_MINUTES))
    await db.commit()
    await runner.audit(job, "item", "written", item=item, code="written", before=item.before, after=after)


async def _after_error(db: AsyncSession, job: FleetJob, item: FleetJobItem, exc: HTTPException) -> None:
    code = _code_of(exc)
    if code == ErrorCode.NETWORK_APPLY_UNCERTAIN.value:
        item.after = {**(item.after or {}), "written": True}
        _stop(item, "unclear", "apply_uncertain")
    elif code == ErrorCode.TUNABLE_REVERTED_UNHEALTHY.value:
        _stop(item, "failed", "reverted_unhealthy")
    elif code == ErrorCode.TUNABLE_REVERT_FAILED.value:
        item.after = {**(item.after or {}), "written": True}
        _stop(item, "revert_failed", "revert_failed_api", **_params_of(exc))      # the firewall still holds the damaging value: resume must refuse (review H2)
    elif code == ErrorCode.NETWORK_BACKUP_FAILED.value:
        _stop(item, "not_started", "backup_failed")
    elif code in (ErrorCode.NETWORK_CHANGE_BLOCKED.value, ErrorCode.NETWORK_ACK_STALE.value, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN.value):
        _stop(item, "blocked", "changed_since_preview" if code != ErrorCode.NETWORK_CHANGE_BLOCKED.value else "blocked_by_preview", **_params_of(exc))
    else:
        _stop(item, "failed", "error", error=code)
    await db.commit()
    await runner.audit(job, "item", item.status, item=item, code=item.result["code"], error=code)


async def on_interrupted(db: AsyncSession, job: FleetJob, item: FleetJobItem) -> None:
    if item.phase != "revert":
        item.after = {**(item.after or {}), "written": None}      # whether the write went out is not known (a cut-off WAY BACK keeps what is known: it was written)
    await runner.audit(job, "item", "unclear", item=item, code="interrupted")


async def on_wave_end(db: AsyncSession, job: FleetJob, pending: list[FleetJobItem]) -> None:
    """The wave is written: every firewall of it gets the same deadline, from now."""
    deadline = _now() + timedelta(minutes=int(job.options.get("confirm_minutes") or DEFAULT_CONFIRM_MINUTES))
    for item in pending:
        item.revert_deadline = deadline


runner.register("setting_", step, on_interrupted, on_wave_end)


# ── the decision after a wave ──────────────────────────────────────────────────────────────────────────────────

def _undecided(items: list[FleetJobItem]) -> list[FleetJobItem]:
    """The written firewalls of the wave that waits for the decision."""
    return [i for i in items if i.status == "pending_confirm"]


async def confirm(db: AsyncSession, job: FleetJob) -> FleetJob:
    """Keep the wave: its firewalls are confirmed and the next wave starts. Refused after the deadline (the sweeper takes the wave back)."""
    async with resource_lease("fleet-job", job.id, ErrorCode.SETTING_ROLLOUT_HOST_BUSY):
        await db.refresh(job)
        if job.status != "awaiting_confirm":
            raise api_error(409, ErrorCode.SETTING_ROLLOUT_STATE, state=job.status)
        items = await runner.items_of(db, job.id)
        pending = [i for i in items if i.status == "pending_confirm"]
        if any(i.revert_deadline is not None and i.revert_deadline < _now() for i in pending):
            raise api_error(409, ErrorCode.SETTING_ROLLOUT_STATE, state="expired")
        for item in pending:
            runner.finish_item(item, "confirmed", "confirmed")
        job.status, job.pause_reason, job.pause_detail = "running", None, None
        job.revision += 1
        await db.commit()
        runner.wake()
        await runner.audit(job, "wave", "confirmed", hosts=[i.host_name for i in pending])
    return job


async def _revert_item(db: AsyncSession, job: FleetJob, item: FleetJobItem, written_too: frozenset[str]) -> None:
    """The counter-change of one written firewall, through the single path (every protection rule holds): only when the firewall still holds what the job wrote."""
    kind, key = job.subject["kind"], job.subject["key"]
    host = await db.get(OpnsenseHost, item.host_id) if item.host_id else None
    if host is None or not host.enabled:
        _stop(item, "revert_failed", "host_unavailable")
        return
    cell = await read_cell(host, kind, key)
    send = (item.after or {}).get("send") or {}
    written_uuid = (item.after or {}).get("uuid")
    old = (item.before or {}).get("fields") or {}
    if cell.status != "ok" or cell.ambiguous:
        _stop(item, "revert_failed", "unreadable")
        return
    if item.action == "del":
        holds = cell.uuid is None
    else:
        holds = cell.uuid is not None and cell.uuid == written_uuid and _equal(send, cell.before)
    if not holds:
        _stop(item, "revert_failed", "revert_refused")
        return
    if item.action == "add":
        action, uuid_, fields = "del", written_uuid, {}
    elif item.action == "set":
        action, uuid_, fields = "set", written_uuid, {k: old.get(k, "") for k in send}
    else:
        action, uuid_, fields = "add", None, {k: v for k, v in old.items() if k in DESIRED_FIELDS[kind]}
    try:
        plan = await ncs.preview(db, host, kind, action, uuid_, fields, fresh=True, written_too=written_too)
        if plan["blocks"]:
            _stop(item, "revert_failed", "blocked_by_preview", reasons=", ".join(b["code"] for b in plan["blocks"]))
            return
        await ncs.execute(db, host, kind, action, uuid_, fields, plan["token"], True, acknowledged_risks=sorted({r["code"] for r in plan["risks"]}), written_too=written_too)
    except HTTPException as exc:
        _stop(item, "revert_failed", "error", error=_code_of(exc))
        return
    except OpnsenseAPIError:
        _stop(item, "revert_failed", "unreadable")
        return
    runner.finish_item(item, "reverted", "reverted")


@guarded_change_gate.taking_back
async def revert_wave(db: AsyncSession, job: FleetJob, *, reason: str) -> FleetJob:
    """Takes the undecided wave back (last written first). All back: the job is cancelled (what is left is skipped). One firewall that could not be taken back: the job pauses and
    cannot be resumed (it would write again); the person looks at the firewall and cancels.

    Also for a PAUSED job: a firewall that failed after an earlier one was written pauses the job with that one still undecided, and its deadline must still end in a
    way back (1.47 review M1). With the lease held no other way back is running, so an item left in ``running`` / ``revert`` by a restart is an interrupted way back:
    it becomes ``revert_failed`` (a person looks at the firewall), never skipped and never silently dropped (review M5)."""
    async with resource_lease("fleet-job", job.id, ErrorCode.SETTING_ROLLOUT_HOST_BUSY):
        await db.refresh(job)
        if job.status not in ("awaiting_confirm", "paused"):
            raise api_error(409, ErrorCode.SETTING_ROLLOUT_STATE, state=job.status)
        items = await runner.items_of(db, job.id)
        wave = _undecided(items)
        stuck = [i for i in items if i.status == "running" and i.phase == "revert"]
        if job.status == "paused" and not wave and not stuck:
            raise api_error(409, ErrorCode.SETTING_ROLLOUT_STATE, state=job.status)
        names = {i.host_name for i in items}
        failed = bool(stuck)
        for item in stuck:
            _stop(item, "revert_failed", "interrupted")
            await runner.audit(job, "item", item.status, item=item, code="interrupted", reason=reason)
        for item in sorted(wave, key=lambda i: -i.position):
            item.status, item.phase, item.phase_since = "running", "revert", _now()
            await db.commit()
            await _revert_item(db, job, item, frozenset(names - {item.host_name}))
            failed = failed or item.status == "revert_failed"
            await db.commit()
            await runner.audit(job, "item", item.status, item=item, code=(item.result or {}).get("code"), reason=reason)
        if failed:
            runner.pause(job, "revert_failed", {"reason": reason})
        else:
            for item in items:
                if item.status in runner.OPEN and not runner.in_flight(item):
                    runner.finish_item(item, "skipped", "cancelled")
            runner.end_job(job, "cancelled", "expired" if reason == "expired" else "reverted")      # a wave taken back is not a job somebody cancelled
        job.revision += 1
        await db.commit()
        await runner.audit(job, "wave", "reverted" if not failed else "revert_failed", reason=reason, hosts=[i.host_name for i in wave])
    return job


async def sweep_expired(db: AsyncSession) -> list[uuid.UUID]:
    """The deadline of a wave passed without a decision: the wave is taken back (like an unconfirmed rule deployment). Returns the jobs it handled."""
    jobs = list((await db.scalars(select(FleetJob).where(FleetJob.kind == KIND, FleetJob.status.in_(("awaiting_confirm", "paused"))))).all())
    done: list[uuid.UUID] = []
    for job in jobs:
        items = await runner.items_of(db, job.id)
        due = [i for i in items if i.status == "pending_confirm" and i.revert_deadline is not None and i.revert_deadline <= _now()]
        due += [i for i in items if i.status == "running" and i.phase == "revert" and i.phase_since is not None and _now() - i.phase_since > runner.INTERRUPTED_AFTER]
        if not due or (job.status == "paused" and job.pause_reason == "cancel_requested"):
            continue
        token = audit_service.context.set({"actor": f"{job.started_by or job.created_by} (job)"[:150], "id": str(job.id)})
        try:
            await revert_wave(db, job, reason="expired")
            done.append(job.id)
        except HTTPException:
            await db.rollback()            # a decision or another process was faster
        except Exception:  # noqa: BLE001 - one job must not stop the others
            logger.exception("Settings roll-out %s: reverting the expired wave failed", job.id)
            await db.rollback()
        finally:
            audit_service.context.reset(token)
    return done


# ── the way back after the job is over ─────────────────────────────────────────────────────────────────────────

async def undo_draft(db: AsyncSession, job: FleetJob, *, actor: str, actor_id: uuid.UUID | None) -> FleetJob:
    """A NEW draft that puts every firewall this job wrote (and a person confirmed) back to what it held before. A job of its own: preview, acknowledgement, approval. Only
    firewalls that still hold what this job wrote are in it; the others are named in ``skipped_changed``."""
    if job.status in ("draft", "running", "awaiting_confirm"):
        raise api_error(409, ErrorCode.SETTING_ROLLOUT_STATE, state=job.status)
    # RV30 (audit 7): a second click must not make a second draft. The take-back that is waiting as a draft is handed out again; one that is running (or paused) is named.
    # RV33: two clicks in the same instant (two tabs) both passed the check before either had inserted: the check and the insert now run one after another per job
    # (transaction lock, released at the commit), so the second caller finds the first one's draft.
    await db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"), {"key": f"setting-undo:{job.id}"})
    for other in (await db.scalars(select(FleetJob).where(FleetJob.kind == KIND, FleetJob.id != job.id).order_by(FleetJob.created_at.desc()).limit(200))).all():
        if (other.subject or {}).get("undo_of") != str(job.id) or other.status not in ("draft", *runner.LIVE_JOB):
            continue
        if other.status == "draft":
            return other
        raise api_error(409, ErrorCode.SETTING_ROLLOUT_UNDO_RUNNING)
    kind, key = job.subject["kind"], job.subject["key"]
    written = [i for i in await runner.items_of(db, job.id) if i.status == "confirmed" and i.host_id and (i.after or {}).get("written")]
    hosts = {h.id: h for h in [await db.get(OpnsenseHost, i.host_id) for i in written] if h is not None}
    cells = await _cells(list(hosts.values()), kind, key)
    plan_items: list[tuple[OpnsenseHost, str, str | None, dict, dict]] = []
    skipped: list[str] = []
    for item in written:
        host = hosts.get(item.host_id)
        if host is None:
            continue
        cell = cells[host.id]
        send, old = (item.after or {}).get("send") or {}, (item.before or {}).get("fields") or {}
        written_uuid = (item.after or {}).get("uuid")
        holds = cell.status == "ok" and not cell.ambiguous and (cell.uuid is None if item.action == "del" else cell.uuid == written_uuid and _equal(send, cell.before))
        if not holds:
            skipped.append(host.name)
            continue
        if item.action == "add":
            plan_items.append((host, "del", written_uuid, {}, _view_fields(cell.before)))
        elif item.action == "set":
            plan_items.append((host, "set", written_uuid, {k: old.get(k, "") for k in send}, _view_fields(cell.before)))
        else:
            plan_items.append((host, "add", None, {k: v for k, v in old.items() if k in DESIRED_FIELDS[kind]}, {}))
    if kind == "tunable" and plan_items:
        # A protected setting (kern.ipc.tls.enable) is only written as 0 and its 0 row stays: the way back would remove the row or write the old value, which the guard
        # refuses. Such a draft could never be started (1.47 R-C C2), so it is not made.
        allowed = [p for p in plan_items if not tunable_guard.ktls_blocks(p[1], p[4], p[3] if p[1] == "add" else {**p[4], **p[3]})]
        if not allowed:
            raise api_error(409, ErrorCode.SETTING_ROLLOUT_PROTECTED)
        plan_items = allowed
    if not plan_items:
        raise api_error(409, ErrorCode.SETTING_ROLLOUT_NOTHING_TO_UNDO)
    options = {"canary_host_id": None, "wave_size": None, "confirm_minutes": int(job.options.get("confirm_minutes") or DEFAULT_CONFIRM_MINUTES), "pause_after_wave": False}
    sync = await _sync_roles(db, [p[0] for p in plan_items], kind)
    placed = _order([p[0] for p in plan_items], sync, options)
    by_host = {p[0].id: p for p in plan_items}
    subject = {"kind": kind, "key": key, "mode": "undo", "desired": {}, "source": {"type": "undo"}, "undo_of": str(job.id), "host_count": len(placed), "skipped_changed": sorted(skipped)}
    new = FleetJob(kind=KIND, subject=subject, status="draft", options=options, acknowledged_risks=[], created_by=actor[:150], created_by_id=actor_id)
    db.add(new)
    await db.flush()
    items = []
    for host, wave, position in placed:
        _h, action, row_uuid, send, expected = by_host[host.id]
        item = FleetJobItem(job_id=new.id, host_id=host.id, host_name=host.name, wave=wave, position=position, action=action, target_uuid=row_uuid, expected_before=expected,
                            status="queued", result={}, before={}, after={"send": send})
        db.add(item)
        items.append(item)
    await db.flush()
    new.fingerprint = rollout_fingerprint(new, items)
    await db.commit()
    await runner.audit(new, "create", "success", hosts=[i.host_name for i in items], undo_of=str(job.id), mode="undo")
    return new


# ── what the API shows ─────────────────────────────────────────────────────────────────────────────────────────

def item_view(item: FleetJobItem) -> dict:
    result, after = item.result or {}, item.after or {}
    return {"id": str(item.id), "host_id": str(item.host_id) if item.host_id else None, "host_name": item.host_name, "wave": item.wave, "position": item.position,
            "action": item.action, "status": item.status, "phase": item.phase, "started_at": item.started_at, "finished_at": item.finished_at,
            "code": result.get("code"), "params": result.get("params") or {}, "attempts": result.get("attempts", 0), "revert_deadline": item.revert_deadline,
            "before": (item.before or {}).get("fields") or {}, "expected": item.expected_before or {}, "send": after.get("send") or {}, "type": after.get("type"), "health": after.get("health"),
            "reboot_needed": bool(after.get("reboot_needed"))}


def job_view(job: FleetJob, items: list[FleetJobItem]) -> dict:
    counts: dict[str, int] = {}
    for item in items:
        counts[item.status] = counts.get(item.status, 0) + 1
    pending = [i.revert_deadline for i in items if i.status == "pending_confirm" and i.revert_deadline is not None]
    s = job.subject or {}
    return {"id": str(job.id), "kind": s.get("kind"), "key": s.get("key"), "mode": s.get("mode"), "desired": s.get("desired") or {}, "source": s.get("source") or {},
            "undo_of": s.get("undo_of"), "skipped_unchanged": s.get("skipped_unchanged") or [], "skipped_changed": s.get("skipped_changed") or [],
            "status": runner.public_status(job), "end_reason": job.end_reason, "pause_reason": job.pause_reason, "pause_detail": job.pause_detail, "current_wave": job.current_wave,
            "wave_count": len({i.wave for i in items}), "options": job.options, "acknowledged_risks": job.acknowledged_risks,
            "created_by": job.created_by, "created_at": job.created_at, "started_by": job.started_by, "started_at": job.started_at, "finished_at": job.finished_at,
            "confirm_deadline": min(pending) if pending else None, "counts": counts, "items": [item_view(i) for i in items],
            "undo_pending": False,       # the list sets it: a take-back of this job is waiting as a draft or running (RV30)
            "undo_protected": s.get("kind") == "tunable" and s.get("key") == tunable_guard.KTLS,
            "boot_tunable": any((i.after or {}).get("type") == "t" and i.status in ("pending_confirm", "confirmed") for i in items) and s.get("kind") == "tunable"}


def mark_undo_pending(views: list[dict]) -> list[dict]:
    """On the list: a job whose take-back is a draft or still running is marked, so the page offers no second take-back."""
    open_undo = {v["undo_of"] for v in views if v.get("undo_of") and v["status"] in ("draft", *runner.LIVE_JOB)}
    for view in views:
        view["undo_pending"] = view["id"] in open_undo
    return views
