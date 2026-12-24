"""The configuration baseline of a firewall: overview, detail, the comparison on request, and setting / ending a baseline (1.47, A-5).

Reading (`backups.read`) comes from what the nightly comparison stored (`baseline_drift_state`: levels, counts and fingerprints, no value) and, for the detail, from
a comparison that is computed on request with a random salt per request. Setting, ending and comparing now (`backups.baseline`) change OPNexus's own record only:
nothing here writes to a firewall (the way back is the existing restore hand-over of stage 1, which the page links to).

* The values of the user and group area (names, descriptions) are personal data: they are in the answer only for an account with `hosts.accounts` (and then the
  view is audited without content, like the fleet matrix). Without the right the area shows counts, levels and generalised paths.
* Secrets never leave: every mark that stands for one is replaced by a constant before the answer is built.
"""
import os
import re
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.baseline_drift import BaselineDriftState
from app.models.config_baseline import ConfigBaseline
from app.models.host import OpnsenseHost
from app.models.notification import NotificationProblem
from app.models.user import AdminUser
from app.routers.auth import current_user
from app.services import (audit_service, backup_store, baseline_compare, baseline_map, baseline_drift_service as drift, baseline_service, baseline_severity as sev,
                          config_noise, config_sections, notification_mute_service)
from app.services.backup_diff_service import InvalidConfig

router = APIRouter(tags=["baselines"])

_MARK = re.compile(r"‹[0-9a-f]{12}›")
SECRET_PLACEHOLDER = "‹secret›"
HISTORY_LIMIT = 200


class BaselineSet(BaseModel):
    snapshot_id: str | None = Field(default=None, max_length=100)      # None = the newest backup of the firewall
    note: str | None = Field(default=None, max_length=baseline_service.NOTE_LIMIT)


async def _host(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    host = await db.get(OpnsenseHost, host_id)
    if host is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return host


def _baseline_read(row: ConfigBaseline | None) -> dict | None:
    if row is None:
        return None
    return {"id": str(row.id), "snapshot_id": row.snapshot_id, "sha256": row.sha256, "approved_by": row.approved_by, "approved_at": row.approved_at.isoformat(),
            "note": row.note, "active": bool(row.active), "deactivated_at": row.deactivated_at.isoformat() if row.deactivated_at else None,
            "deactivated_by": row.deactivated_by}


def _state_read(row: BaselineDriftState | None, threshold: int) -> dict:
    """What the page needs of a stored state. ``alarm`` says whether the alarm level is reached by an area that counts."""
    if row is None:
        return {"state": "pending", "code": None, "severity": None, "alarm": False, "generation": 0, "compared_at": None, "compared_snapshot_id": None,
                "sections": [], "unknown_count": 0, "sync_source": None, "partner_name": None, "duration_ms": None}
    return {"state": row.state, "code": row.code, "severity": row.severity, "alarm": bool(drift.counting(row, threshold)) or row.state == drift.INTEGRITY,
            "generation": row.generation, "compared_at": row.compared_at.isoformat() if row.compared_at else None,
            "compared_snapshot_id": row.compared_snapshot_id, "sections": row.sections or [], "unknown_count": row.unknown_count, "sync_source": row.sync_source,
            "partner_name": (row.ha or {}).get("partner"), "duration_ms": row.duration_ms}


async def _alarm_marks(db: AsyncSession) -> dict[str, dict]:
    """{host id: {acknowledged_by, acknowledged_at, muted_until}} of the open baseline alarms: what the 1.46 acknowledge and mute marks show next to a firewall."""
    rows = (await db.scalars(select(NotificationProblem).where(NotificationProblem.problem_type == "baseline_drift", NotificationProblem.status == "open"))).all()
    mutes = await notification_mute_service.active_mutes(db)
    out: dict[str, dict] = {}
    for row in rows:
        host = notification_mute_service.host_of(row)
        if host:
            until = notification_mute_service.muted_until(mutes, row)
            out[host] = {"problem_id": str(row.id), "acknowledged_by": row.acknowledged_by, "acknowledged_at": row.acknowledged_at.isoformat() if row.acknowledged_at else None,
                         "muted_until": until.isoformat() if until else None}
    return out


@router.get("/baselines")
async def overview(db: AsyncSession = Depends(get_db)):
    """The fleet at a glance, from the database only: per firewall the state of the last comparison, the baseline, the areas with their levels and counts."""
    threshold = drift.alarm_threshold()
    hosts = (await db.scalars(select(OpnsenseHost).order_by(OpnsenseHost.name))).all()
    baselines = {b.host_id: b for b in (await db.scalars(select(ConfigBaseline).where(ConfigBaseline.active.is_(True)))).all()}
    states = await drift.list_states(db)
    marks = await _alarm_marks(db)
    rows, counts = [], {"high": 0, "medium": 0, "low": 0, "clean": 0, "no_baseline": 0, "error": 0, "other": 0}
    for host in hosts:
        baseline = baselines.get(host.id)
        state = _state_read(states.get(host.id) if baseline is not None or host.id in states else None, threshold)
        if baseline is None:
            state["state"] = "no_baseline" if host.enabled else state["state"]
        rows.append({"host_id": str(host.id), "name": host.name, "cluster_name": host.cluster_name, "enabled": host.enabled, **state,
                     "baseline": _baseline_read(baseline), "marks": marks.get(str(host.id))})
        if not host.enabled:
            continue
        if baseline is None:
            counts["no_baseline"] += 1
        elif state["state"] == drift.DRIFT and state["severity"] in ("high", "medium", "low"):
            counts[state["severity"]] += 1
        elif state["state"] == drift.INTEGRITY:
            counts["high"] += 1
        elif state["state"] == drift.CLEAN:
            counts["clean"] += 1
        elif state["state"] in (drift.ERROR, drift.NO_BACKUP, drift.STALE):
            counts["error"] += 1
        else:
            counts["other"] += 1
    return {"alarm_level": sev.threshold_level(threshold), "counts": counts, "hosts": rows}


@router.get("/baselines/history")
async def history(limit: int = Query(default=100, ge=1, le=HISTORY_LIMIT), db: AsyncSession = Depends(get_db)):
    """Every baseline of every firewall, newest first: who approved which backup when, and who ended it. No content."""
    names = {h.id: h.name for h in (await db.scalars(select(OpnsenseHost))).all()}
    rows = (await db.scalars(select(ConfigBaseline).order_by(ConfigBaseline.approved_at.desc(), ConfigBaseline.id).limit(limit))).all()
    return {"items": [{**_baseline_read(r), "host_id": str(r.host_id), "host_name": names.get(r.host_id)} for r in rows]}


@router.get("/hosts/{host_id}/baseline")
async def detail(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await _host(db, host_id)
    active = await baseline_service.get_active(db, host_id)
    state = await drift.get_state(db, host_id) if active is not None else None
    history_rows = await baseline_service.list_history(db, host_id, 50)
    return {"host_id": str(host.id), "name": host.name, "cluster_name": host.cluster_name, "enabled": host.enabled, "alarm_level": sev.threshold_level(drift.alarm_threshold()),
            "baseline": _baseline_read(active), "state": _state_read(state, drift.alarm_threshold()), "history": [_baseline_read(r) for r in history_rows],
            "marks": (await _alarm_marks(db)).get(str(host_id))}


def _scrub(value):
    """A value of a diff for the page: no mark of a secret, whatever the salt was."""
    if isinstance(value, str):
        return SECRET_PLACEHOLDER if _MARK.search(value) else value
    if isinstance(value, dict):
        return {k: _scrub(v) for k, v in value.items()}
    return value


def _entry_out(entry: dict, show_values: bool, labels: dict[str, str] | None = None, single: dict[str, str] | None = None) -> dict:
    out = {"id": entry["id"], "severity": entry["severity"], "reason": entry["reason"]}
    if show_values:
        out["path"] = entry["path"]
        label = baseline_map.label_of_path(entry["path"], labels or {}, single)
        if label:
            out["label"] = _scrub(label)             # the name of the object behind a key in the path (a rule's description), so the page does not show a raw identifier
            if "[" not in entry["path"]:             # a path without a key (one item on each side): says which segment of the path the name belongs to
                hit = baseline_map.single_label(entry["path"], single or {})
                if hit:
                    out["label_at"] = hit[1]
        for field in ("before", "after", "value", "was"):
            if field in entry:
                out[field] = _scrub(entry[field])
    else:
        out["path"] = baseline_compare.generalise(entry["path"]) or ""
    if entry.get("expected"):
        out["expected"] = True
        if entry.get("rolled_out_at"):
            out["rolled_out_at"] = entry["rolled_out_at"]
    return out


@router.get("/hosts/{host_id}/baseline/diff")
async def diff(host_id: uuid.UUID, request: Request, snapshot_id: str | None = Query(default=None, max_length=100), db: AsyncSession = Depends(get_db)):
    """The deviation from the baseline, worked out now (against the newest backup, or the one named), with the values. The user and group area only with
    `hosts.accounts`. Secrets only as a constant. Nothing is stored."""
    host = await _host(db, host_id)
    active = await baseline_service.get_active(db, host_id)
    if active is None:
        raise api_error(404, ErrorCode.BASELINE_NOT_FOUND)
    snapshots = backup_store.list_snapshots(host_id)
    target = snapshot_id or (snapshots[0]["id"] if snapshots else None)
    if target is None or target not in {s["id"] for s in snapshots}:
        raise api_error(404, ErrorCode.BACKUP_NICHT_GEFUNDEN)
    base, new = backup_store.read_snapshot(host_id, active.snapshot_id), backup_store.read_snapshot(host_id, target)
    if base is None:
        raise api_error(409, ErrorCode.BASELINE_FILE_UNAVAILABLE)
    if new is None:
        raise api_error(404, ErrorCode.BACKUP_NICHT_GEFUNDEN)
    try:
        expected = await drift.expectation_for(db, host_id, active, new)
        result = baseline_compare.compare(base, new, drift.fingerprint_key(), expected, salt=os.urandom(16))
    except InvalidConfig as exc:
        raise api_error(422, ErrorCode.BACKUP_UNLESBAR, reason=str(exc)) from exc
    may_accounts = permissions.has(request, "hosts.accounts")
    labels = {**baseline_map.item_labels(base), **baseline_map.item_labels(new)}          # the newest file names an item first
    single = {**baseline_map.single_item_labels(base), **baseline_map.single_item_labels(new)}      # RV9 B3: a list with one item on each side has no key in the path
    sections = {}
    for area, sec in result["sections"].items():
        show = may_accounts or area != "users"
        sections[area] = {
            "severity": sec["severity"], "reason": sec["reason"], "counts": sec["counts"], "truncated": sec["truncated"], "suppressed": sec["suppressed"],
            "values_hidden": not show,
            **{kind: [_entry_out(e, show, labels, single) for e in sec[kind]] for kind in (*baseline_compare.KINDS, "rekeyed")},
        }
    if may_accounts and "users" in sections:
        await audit_service.persist(kind="backup", action="baseline_accounts_view", status="ok", host_id=str(host.id), host_name=host.name,
                                    details={"source": "baseline_diff", "entries": sum(sections["users"]["counts"].values())})
    return {"host_id": str(host.id), "baseline": _baseline_read(active), "snapshot_id": target, "clean": result["clean"], "sections": sections,
            "unknown": [g for g in (baseline_compare.generalise(p) for p in result["unknown"]) if g],
            "noise_fields": sorted({n.pattern.rsplit("/", 1)[-1].lstrip("@") for n in config_noise.NOISE}),
            "order": list(config_sections.SECTIONS)}


@router.post("/hosts/{host_id}/baseline", status_code=201)
async def set_baseline(host_id: uuid.UUID, payload: BaselineSet, background: BackgroundTasks, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    """Makes a stored backup the baseline (default: the newest). The previous baseline of this firewall ends. While the firewall deviates, taking the
    deviation over as the new baseline needs a note (a decision should say why). The comparison runs right away."""
    host = await _host(db, host_id)
    snapshots = backup_store.list_snapshots(host_id)
    target = payload.snapshot_id or (snapshots[0]["id"] if snapshots else None)
    if target is None:
        raise api_error(404, ErrorCode.BACKUP_NICHT_GEFUNDEN)
    state = await drift.get_state(db, host_id)
    if state is not None and state.state in (drift.DRIFT, drift.INTEGRITY) and not (payload.note or "").strip():
        raise api_error(422, ErrorCode.BASELINE_NOTE_REQUIRED)
    try:
        row = await baseline_service.set_baseline(db, host, target, user.username, payload.note)
    except baseline_service.BaselineError as exc:
        if exc.reason == "snapshot_invalid":
            raise api_error(422, ErrorCode.BACKUP_UNLESBAR, reason=exc.reason) from exc
        raise api_error(404, ErrorCode.BACKUP_NICHT_GEFUNDEN) from exc
    state = await drift.compare_host(db, host)
    background.add_task(drift.check_alarm_now)   # after the answer: the alarm follows the state now, not with the next round of the notification loop
    return {"baseline": _baseline_read(row), "state": _state_read(state, drift.alarm_threshold())}


@router.delete("/hosts/{host_id}/baseline")
async def end_baseline(host_id: uuid.UUID, background: BackgroundTasks, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    host = await _host(db, host_id)
    row = await baseline_service.deactivate(db, host, user.username)
    if row is None:
        raise api_error(404, ErrorCode.BASELINE_NOT_FOUND)
    state = await drift.compare_host(db, host)
    background.add_task(drift.check_alarm_now)   # after the answer: the alarm follows the state now, not with the next round of the notification loop
    return {"baseline": _baseline_read(row), "state": _state_read(state, drift.alarm_threshold())}


@router.post("/hosts/{host_id}/baseline/compare")
async def compare_now(host_id: uuid.UUID, background: BackgroundTasks, db: AsyncSession = Depends(get_db)):
    """Compares this firewall with its newest backup now (stores the result like the nightly run does). Takes no backup and asks no firewall."""
    host = await _host(db, host_id)
    if await baseline_service.get_active(db, host_id) is None:
        raise api_error(404, ErrorCode.BASELINE_NOT_FOUND)
    state = await drift.compare_host(db, host)
    background.add_task(drift.check_alarm_now)   # after the answer: the alarm follows the state now, not with the next round of the notification loop
    return {"state": _state_read(state, drift.alarm_threshold())}
