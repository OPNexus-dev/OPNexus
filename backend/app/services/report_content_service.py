"""The content of a scheduled report (1.47, A-8): one table per kind, as data, as an HTML part and as CSV.

Nothing is written and no firewall is asked: every kind is built from what OPNexus stores already (the audit trail, the stored security results, the rule lifecycle,
the nightly baseline comparison), narrowed to the firewalls of a device group when the schedule names one. The same data feeds the HTML part (at most ``MAX_HTML_ROWS``
rows, with a note when it was cut) and the CSV attachment (every row; each cell is protected against spreadsheet formulas like the other CSV exports). There is no PDF
on the server (decision E4): "Print as PDF" is the print view of the report page in the web interface.

What a report may hold is what its read right shows on the matching page: the change report the audit list, the security report the stored results, the recertification
the rule list with its lifecycle data, the baseline report the overview of the baselines (levels, counts and area names, never a value).
"""
import csv
import html
import io
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.compliance_result import ComplianceResult
from app.models.config_baseline import ConfigBaseline
from app.models.host import OpnsenseHost
from app.models.policy import DeviceGroup
from app.services import audit_report_service, baseline_drift_service as drift, compliance_service, notification_i18n, rule_lifecycle_store
from app.services.audit_report_service import _cell
from app.services.report_texts import tr
from app.version import APP_VERSION

KINDS = ("changes", "security", "recertification", "baselines")
# What a report needs to be read: the right of the page that shows the same data.
READ_RIGHT = {"changes": "audit.read", "security": "security.read", "recertification": "policy.read", "baselines": "backups.read"}
MAX_HTML_ROWS = 100


class FeatureOff(Exception):
    """The function behind the report is switched off (the rule lifecycle): nothing to send."""


class GroupGone(Exception):
    """The device group of the schedule does not exist any more."""


@dataclass
class ReportData:
    kind: str
    title: str
    scope: str
    period: str | None
    summary: list[tuple[str, str]] = field(default_factory=list)
    columns: list[str] = field(default_factory=list)
    rows: list[list[str]] = field(default_factory=list)
    truncated: bool = False         # the source itself cut the list (the change report caps its operations)


def _utc(value: datetime | str | None) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M")


def period_start(cadence: str, slot: datetime) -> datetime:
    """The start of the period a report covers: one step of the rhythm before the slot (a month is the same day of the month before; the day is at most 28)."""
    if cadence == "daily":
        return slot - timedelta(days=1)
    if cadence == "weekly":
        return slot - timedelta(days=7)
    year, month = (slot.year, slot.month - 1) if slot.month > 1 else (slot.year - 1, 12)
    return slot.replace(year=year, month=month)


async def group_hosts(db: AsyncSession, group_id: uuid.UUID | None) -> tuple[str | None, list[OpnsenseHost] | None]:
    """(name of the group, its firewalls); (None, None) without a group. Raises GroupGone."""
    if group_id is None:
        return None, None
    from sqlalchemy.orm import selectinload
    group = await db.get(DeviceGroup, group_id, options=[selectinload(DeviceGroup.hosts)])
    if group is None:
        raise GroupGone()
    return group.name, sorted(group.hosts, key=lambda h: h.name.lower())


async def build(db: AsyncSession, kind: str, language: str, *, slot: datetime, cadence: str, group_id: uuid.UUID | None = None) -> ReportData:
    name, hosts = await group_hosts(db, group_id)
    scope = tr("scope.group", language, name=name) if name is not None else tr("scope.all", language)
    host_ids = {h.id for h in hosts} if hosts is not None else None
    builder = {"changes": _changes, "security": _security, "recertification": _recertification, "baselines": _baselines}[kind]
    data = ReportData(kind=kind, title=tr(f"title.{kind}", language), scope=scope, period=None)
    await builder(db, data, language, slot=slot, cadence=cadence, host_ids=host_ids, group_id=group_id)
    return data


async def _changes(db, data: ReportData, language, *, slot, cadence, host_ids, group_id) -> None:
    since = period_start(cadence, slot)
    data.period = tr("period", language, since=_utc(since), until=_utc(slot))
    report = await audit_report_service.change_report(db, since=since, until=slot, host_ids=[str(i) for i in host_ids] if host_ids is not None else None)
    data.truncated = report["truncated"]
    data.summary = [(tr("count.operations", language), str(report["total"]))]
    data.columns = [tr(k, language) for k in ("col.time", "col.account", "col.type", "col.action", "col.object", "col.firewalls", "col.result", "col.comment")]
    for op in report["items"]:
        data.rows.append([_utc(op["started_at"]), op["actor"] or "", op["kind"] or "", op["action"] or "", op["entity_name"] or "",
                          "; ".join(h["name"] or h["id"] or "" for h in op["hosts"]), op["result"] or "", op["comment"] or ""])


async def _security(db, data: ReportData, language, *, slot, cadence, host_ids, group_id) -> None:
    data.period = tr("asof", language, when=_utc(slot))
    hosts = (await db.scalars(select(OpnsenseHost).order_by(OpnsenseHost.name))).all()
    results = {r.host_id: r for r in (await db.scalars(select(ComplianceResult))).all()}
    data.columns = [tr(k, language) for k in ("col.firewall", "col.score", "col.grade", "col.critical", "col.high", "col.medium", "col.low", "col.checked")]
    shown = [h for h in hosts if host_ids is None or h.id in host_ids]
    shown.sort(key=lambda h: (results[h.id].score if h.id in results and results[h.id].score is not None else 101, h.name.lower()))
    for host in shown:
        row = results.get(host.id)
        if row is None or row.score is None:
            data.rows.append([host.name, "", "", "", "", "", "", _utc(row.checked_at) if row else ""])
            continue
        counts = compliance_service.counts(row.findings or [])
        data.rows.append([host.name, str(row.score), compliance_service.grade(row.score), str(counts["critical"]), str(counts["high"]), str(counts["medium"]),
                          str(counts["low"]), _utc(row.checked_at)])
    data.summary = [(tr("count.firewalls", language), str(len(shown)))]


async def _recertification(db, data: ReportData, language, *, slot, cadence, host_ids, group_id) -> None:
    data.period = tr("asof", language, when=_utc(slot))
    try:
        everything = await rule_lifecycle_store.report(db, "all", group_id)
    except Exception as exc:     # HTTPException 409 RULE_LIFECYCLE_DISABLED
        if getattr(exc, "status_code", None) == 409:
            raise FeatureOff() from exc
        raise
    report = await rule_lifecycle_store.report(db, "review_due", group_id)
    data.summary = [(tr("count.rules", language), str(everything.total)),
                    (tr("count.review_due", language), str(everything.counts.get("review_due", 0))),
                    (tr("count.review_overdue", language), str(everything.counts.get("review_overdue", 0))),
                    (tr("count.expiring", language), str(everything.counts.get("expiring", 0))),
                    (tr("count.expired", language), str(everything.counts.get("expired", 0)))]
    data.columns = [tr(k, language) for k in ("col.rule", "col.interface", "col.owner", "col.ticket", "col.review_on", "col.reviewed", "col.expires", "col.expiry_state")]
    for item in report.items:
        review = str(item.review_on or "")
        if review and item.review_state in ("due", "overdue"):
            review += f" ({tr('review.' + item.review_state, language)})"
        data.rows.append([item.description, item.interface or "", item.owner or "", item.ticket or "", review,
                          _utc(item.reviewed_at) + (f" ({item.reviewed_by})" if item.reviewed_at and item.reviewed_by else ""), _utc(item.expires_at),
                          tr(f"expiry.{item.expiry_state}", language) if item.expiry_state != "none" else ""])


async def _baselines(db, data: ReportData, language, *, slot, cadence, host_ids, group_id) -> None:
    data.period = tr("asof", language, when=_utc(slot))
    de = language == "de"
    hosts = (await db.scalars(select(OpnsenseHost).order_by(OpnsenseHost.name))).all()
    active = {b.host_id: b for b in (await db.scalars(select(ConfigBaseline).where(ConfigBaseline.active.is_(True)))).all()}
    states = await drift.list_states(db)
    counts = {"deviating": 0, "clean": 0, "no_baseline": 0, "cannot_judge": 0}
    data.columns = [tr(k, language) for k in ("col.firewall", "col.state", "col.level", "col.areas", "col.compared", "col.approved_by", "col.approved_at")]
    for host in hosts:
        if host_ids is not None and host.id not in host_ids:
            continue
        baseline, state = active.get(host.id), states.get(host.id)
        key = "no_baseline" if baseline is None and host.enabled else (state.state if state is not None else "pending")
        if not host.enabled:
            key = "disabled"
        areas: list[str] = []
        level = ""
        if state is not None and baseline is not None and state.state == drift.DRIFT:
            sections = drift.counting(state, 1)
            areas = [notification_i18n._baseline_section_text(s, de) for s in sections]
            level = tr(f"level.{state.severity}", language) if state.severity in ("high", "medium", "low") else ""
        elif state is not None and state.state == drift.INTEGRITY:
            level = tr("level.high", language)
        if key in ("drift", drift.INTEGRITY):
            counts["deviating"] += 1
        elif key == "clean":
            counts["clean"] += 1
        elif key == "no_baseline":
            counts["no_baseline"] += 1
        elif key != "disabled":
            counts["cannot_judge"] += 1
        data.rows.append([host.name, tr(f"state.{key}", language), level, "; ".join(areas), _utc(state.compared_at) if state is not None else "",
                          baseline.approved_by if baseline is not None else "", _utc(baseline.approved_at) if baseline is not None else ""])
    data.summary = [(tr(f"count.{k}", language), str(n)) for k, n in counts.items()]


def to_csv(data: ReportData) -> bytes:
    """UTF-8 with a byte order mark (so Excel reads umlauts), comma separated, every cell protected against formulas."""
    out = io.StringIO()
    out.write("﻿")
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(data.columns)
    for row in data.rows:
        writer.writerow([_cell(v) for v in row])
    return out.getvalue().encode("utf-8")


def to_text(data: ReportData, language: str, *, name: str, planned_by: str) -> str:
    """The plain text part: the title, the scope, the summary and a pointer to the attachment. The table itself is in the HTML part and the CSV."""
    lines = [data.title, data.scope]
    if data.period:
        lines.append(data.period)
    lines.append("")
    lines += [f"{label}: {value}" for label, value in data.summary]
    if not data.rows:
        lines += ["", tr("empty", language)]
    if data.truncated:
        lines += ["", tr("truncated_source", language)]
    lines += ["", tr("attachment", language), "", tr("created", language, version=APP_VERSION, name=name), tr("planned", language, who=planned_by)]
    return "\n".join(lines)


_TABLE = "border-collapse:collapse;width:100%;font-size:13px"
_CELL = "border-bottom:1px solid #d9dee5;padding:4px 8px;text-align:left;vertical-align:top"


def to_html(data: ReportData, language: str, *, name: str, planned_by: str) -> str:
    """A small self-contained HTML part: inline styles only (mail programs drop <style> and scripts), every value escaped."""
    esc = html.escape
    parts = [f'<div style="font-family:Arial,Helvetica,sans-serif;color:#1e293b;max-width:960px">',
             f'<h2 style="margin:0 0 4px">{esc(data.title)}</h2>',
             f'<p style="margin:0;color:#475569">{esc(data.scope)}{" &middot; " + esc(data.period) if data.period else ""}</p>']
    if data.summary:
        parts.append('<p style="margin:12px 0">' + " &nbsp;|&nbsp; ".join(f"{esc(label)}: <strong>{esc(value)}</strong>" for label, value in data.summary) + "</p>")
    if not data.rows:
        parts.append(f'<p style="margin:12px 0">{esc(tr("empty", language))}</p>')
    else:
        shown = data.rows[:MAX_HTML_ROWS]
        parts.append(f'<table style="{_TABLE}"><thead><tr>' + "".join(f'<th style="{_CELL};background:#f1f5f9">{esc(c)}</th>' for c in data.columns) + "</tr></thead><tbody>")
        for row in shown:
            parts.append("<tr>" + "".join(f'<td style="{_CELL}">{esc(v)}</td>' for v in row) + "</tr>")
        parts.append("</tbody></table>")
        if len(data.rows) > len(shown):
            parts.append(f'<p style="margin:8px 0;color:#92400e">{esc(tr("truncated", language, shown=len(shown), total=len(data.rows)))}</p>')
        if data.truncated:
            parts.append(f'<p style="margin:8px 0;color:#92400e">{esc(tr("truncated_source", language))}</p>')
    parts.append(f'<p style="margin:16px 0 0;font-size:12px;color:#64748b">{esc(tr("attachment", language))}<br>{esc(tr("created", language, version=APP_VERSION, name=name))}<br>'
                 f'{esc(tr("planned", language, who=planned_by))}</p></div>')
    return "".join(parts)
