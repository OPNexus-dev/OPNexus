"""Prometheus exposition of the fleet state (GET /api/metrics).

Deliberately database-only, like the dashboard summary: a scrape must never
fan out live calls to every firewall (an offline host would stall it past the
scraper's timeout and a 15 s scrape interval would hammer the fleet). The
inputs are what OPNexus' own pollers already store:

* host reachability, resources, gateway health and service state — the 60 s resource sampler (a host that
  produced no sample for ``STALE_AFTER`` is reported down),
* CARP role — the latest observed transition (carp_events),
* open problems — the notification engine's problem table,
* pending actions — the same list the dashboard shows,
* baseline comparison (1.47 A-6) — the state table of the nightly comparison and the approved baseline; only counts, states and times,
  never a path, an object name or a value,
* open approval requests by area and rules with an expiry or review that is due — counts only.
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import leader
from app.config import settings
from app.models.approval import ApprovalRequest
from app.models.carp_event import CarpEvent
from app.models.compliance_result import ComplianceResult
from app.models.config_baseline import ConfigBaseline
from app.models.host import OpnsenseHost
from app.models.notification import DEFAULT_SERVICE_WATCHLIST, NotificationProblem
from app.models.resource_sample import HostResourceSample
from app.models.rollout import RolloutRun
from app.models.scheduled_maintenance import ScheduledMaintenance
from app.routers.dashboard import collect_pending_actions
from app.services import approval_registry, baseline_drift_service, compliance_service, gateway_health_service, ha_service, naming_sampler, notification_checks, notification_settings_service
from app.version import APP_VERSION

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
# The sampler runs every 60 s; three missed rounds mean the host is not reachable.
STALE_AFTER = timedelta(seconds=180)


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class _Exposition:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def family(self, name: str, help_text: str, kind: str = "gauge") -> None:
        self.lines.append(f"# HELP {name} {help_text}")
        self.lines.append(f"# TYPE {name} {kind}")

    def sample(self, name: str, value: float, **labels: str) -> None:
        rendered = ",".join(f'{key}="{_escape(str(val))}"' for key, val in labels.items() if val is not None)
        number = repr(float(value)) if not float(value).is_integer() else str(int(value))
        self.lines.append(f"{name}{{{rendered}}} {number}" if rendered else f"{name} {number}")

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


async def _render_ha(out: "_Exposition", db: AsyncSession, now: datetime) -> None:
    """HA pair (docs/HA-H2-DESIGN.md 3.8): this node's view. A standby reports its own replica state, a primary the standby's."""
    snap = await ha_service.collect(db)
    out.family("opnexus_ha_role", "1 for the role of this node's database in the HA pair (primary or replica).")
    if snap.db_role is not None:
        out.sample("opnexus_ha_role", 1, node=settings.ha_node, role=snap.db_role)
    out.family("opnexus_ha_epoch", "HA epoch of this node's database (grows with every promote).")
    out.sample("opnexus_ha_epoch", snap.epoch)
    out.family("opnexus_ha_split_brain", "1 if this node's partner guard fenced it because the partner is leader with an epoch at least as high.")
    out.sample("opnexus_ha_split_brain", 1 if leader.gate is not None and leader.gate.split_brain else 0)
    if snap.replication_lag_bytes is not None:
        out.family("opnexus_ha_replication_lag_bytes", "WAL the standby has not replayed yet (primary's view).")
        out.sample("opnexus_ha_replication_lag_bytes", snap.replication_lag_bytes)
    if snap.slot_retained_bytes is not None:
        out.family("opnexus_ha_slot_retained_bytes", "WAL the replication slot holds back (primary's view).")
        out.sample("opnexus_ha_slot_retained_bytes", snap.slot_retained_bytes)
    if snap.last_sync_at is not None:
        out.family("opnexus_ha_sync_age_seconds", "Seconds since the last successful `opnexus ha sync`.")
        out.sample("opnexus_ha_sync_age_seconds", max(0, int((now - snap.last_sync_at).total_seconds())))


async def _render_naming(out: "_Exposition", db: AsyncSession, hosts, now: datetime) -> None:
    """DHCP pool use and Unbound sums of the name and address sampler (P2-08): the newest sample of each, only when it is younger than 15 minutes
    (a stopped sampler or an unreachable firewall leaves no stale number behind). Database only, numbers only."""
    names = {host.id: host for host in hosts}
    out.family("opnexus_host_dhcp_pool_size", "Addresses in a DHCP pool (last sample, absent when the pool cannot be measured).")
    out.family("opnexus_host_dhcp_pool_used", "Active leases inside a DHCP pool (last sample, absent when not counted).")
    out.family("opnexus_host_dhcp_pool_used_ratio", "Share of a DHCP pool that is leased, 0 to 1 (last sample).")
    out.family("opnexus_host_dhcp_leases_active", "Active leases of a DHCP service, inside a pool or not (last sample).")
    out.family("opnexus_host_dns_queries", "Queries Unbound has answered since it started (last sample; a counter shown as a gauge).")
    out.family("opnexus_host_dns_cache_hit_ratio", "Share of Unbound queries answered from the cache since it started, 0 to 1 (last sample).")
    current = await naming_sampler.current_samples(db, now)
    for (host_id, kind, key), sample in sorted(current.items(), key=lambda item: (str(names[item[0][0]].name) if item[0][0] in names else "", item[0][1], item[0][2])):
        host = names.get(host_id)
        if host is None:
            continue
        labels = {"host": host.name}
        if kind == naming_sampler.KIND_POOL:
            pool = {**labels, "service": key.split(":", 1)[0], "pool": key}
            if sample.size is not None:
                out.sample("opnexus_host_dhcp_pool_size", sample.size, **pool)
            if sample.used is not None:
                out.sample("opnexus_host_dhcp_pool_used", sample.used, **pool)
            if sample.size and sample.used is not None:
                out.sample("opnexus_host_dhcp_pool_used_ratio", round(sample.used / sample.size, 4), **pool)
        elif kind == naming_sampler.KIND_SERVICE and sample.value1 is not None:
            out.sample("opnexus_host_dhcp_leases_active", sample.value1, **labels, service=key)
        elif kind == naming_sampler.KIND_DNS and sample.value1 is not None:
            out.sample("opnexus_host_dns_queries", sample.value1, **labels)
            if sample.value1 > 0 and sample.value2 is not None:
                out.sample("opnexus_host_dns_cache_hit_ratio", round(min(1.0, sample.value2 / sample.value1), 4), **labels)


BASELINE_STATES = ("clean", "drift", "no_baseline", "stale", "error", "integrity")
# The states of the state table that are not one of the six: no_backup and disabled mean "nothing to compare", reported as no_baseline would lie, so
# they are reported as stale (there is a baseline, but no recent comparison); baseline_integrity is "integrity".
_STATE_NAME = {"baseline_integrity": "integrity", "no_backup": "stale", "disabled": "stale"}


async def _render_baselines(out: "_Exposition", db: AsyncSession, hosts, now: datetime) -> None:
    out.family("opnexus_baseline_deviations", "Areas that deviate from the approved baseline, by severity (not those received by sync from the HA partner; only hosts with a deviation).")
    out.family("opnexus_baseline_state", "State of the baseline comparison per firewall (always 1 for the one state that applies): clean, drift, no_baseline, stale, error, integrity.")
    out.family("opnexus_baseline_compared_timestamp_seconds", "Unix time of the last baseline comparison of a firewall.")
    out.family("opnexus_baseline_age_seconds", "Seconds since the approved baseline of a firewall was approved.")
    baselines = {b.host_id: b for b in (await db.scalars(select(ConfigBaseline).where(ConfigBaseline.active.is_(True)))).all()}
    states = await baseline_drift_service.list_states(db)
    for host in hosts:
        labels = {"host": host.name, "cluster": host.cluster_name or ""}
        baseline = baselines.get(host.id)
        row = states.get(host.id)
        if baseline is None:
            state = "no_baseline"
        elif row is None:
            state = "stale"
        else:
            state = _STATE_NAME.get(row.state, row.state)
            if state not in BASELINE_STATES:
                state = "error"
        out.sample("opnexus_baseline_state", 1, **labels, state=state)
        if baseline is not None:
            out.sample("opnexus_baseline_age_seconds", max(0, int((now - baseline.approved_at).total_seconds())), host=host.name)
            if row is not None and row.compared_at is not None:
                out.sample("opnexus_baseline_compared_timestamp_seconds", row.compared_at.timestamp(), host=host.name)
            if row is not None and row.state == baseline_drift_service.DRIFT:
                by_level: dict[str, int] = {}
                for section in baseline_drift_service.counting(row, 1):
                    level = section.get("severity")
                    if level in ("high", "medium", "low"):
                        by_level[level] = by_level.get(level, 0) + 1
                for level in ("high", "medium", "low"):
                    if by_level.get(level):
                        out.sample("opnexus_baseline_deviations", by_level[level], **labels, severity=level)


async def _render_governance(out: "_Exposition", db: AsyncSession) -> None:
    out.family("opnexus_approval_requests_open", "Open approval requests by area (policy, vpn, certificates, network, accounts, system, plugins, ids; other if the area is not known).")
    counts: dict[str, int] = {}
    for request in (await db.scalars(select(ApprovalRequest).where(ApprovalRequest.status == "open"))).all():
        route = approval_registry.BY_KEY.get(request.route_key)
        areas = approval_registry.areas_of(route, request.call_body) if route is not None else frozenset({None})
        for area in areas:
            area = area if area in approval_registry.APPROVAL_AREAS else "other"
            counts[area] = counts.get(area, 0) + 1
    for area, count in sorted(counts.items()):
        out.sample("opnexus_approval_requests_open", count, area=area)

    out.family("opnexus_rule_expiry_due", "Rules whose expiry is in the warning window (due), already past (overdue) or whose switch-off did not go through (problem).")
    expiring = await notification_checks.check_rule_expiring(db)
    problems = await notification_checks.check_rule_expiry_problem(db)
    overdue = sum(1 for v in expiring.values() if v.get("expired"))
    out.sample("opnexus_rule_expiry_due", len(expiring) - overdue, state="due")
    out.sample("opnexus_rule_expiry_due", overdue, state="overdue")
    out.sample("opnexus_rule_expiry_due", len(problems), state="problem")
    out.family("opnexus_rule_review_due", "Rules whose review date is today or past.")
    review = await notification_checks.check_rule_review_due(db)
    out.sample("opnexus_rule_review_due", review.get("review", {}).get("count", 0))


async def render(db: AsyncSession) -> str:
    now = datetime.now(timezone.utc)
    out = _Exposition()

    out.family("opnexus_info", "OPNexus version (always 1).")
    out.sample("opnexus_info", 1, version=APP_VERSION)
    out.family("opnexus_leader", "1 if this backend process runs the background loops (leader lock held), else 0.")
    out.sample("opnexus_leader", 1 if leader.current_role() == leader.LEADER else 0, role=leader.current_role())
    if ha_service.configured():
        await _render_ha(out, db, now)
    disk = notification_checks.server_disk_usage()
    if disk is not None:
        out.family("opnexus_server_disk_used_percent", "Used share of the disk holding OPNexus' Docker volumes (this backend's view).")
        out.sample("opnexus_server_disk_used_percent", round(disk[0], 1))

    hosts = (await db.scalars(select(OpnsenseHost).order_by(OpnsenseHost.name))).all()
    latest_sample = (
        select(HostResourceSample.host_id, func.max(HostResourceSample.sampled_at).label("at"))
        .group_by(HostResourceSample.host_id)
        .subquery()
    )
    samples = {
        sample.host_id: sample
        for sample in (
            await db.scalars(
                select(HostResourceSample).join(
                    latest_sample,
                    (HostResourceSample.host_id == latest_sample.c.host_id)
                    & (HostResourceSample.sampled_at == latest_sample.c.at),
                )
            )
        ).all()
    }
    latest_event = (
        select(CarpEvent.host_id, func.max(CarpEvent.detected_at).label("at")).group_by(CarpEvent.host_id).subquery()
    )
    carp_state = {
        event.host_id: event.to_status
        for event in (
            await db.scalars(
                select(CarpEvent).join(
                    latest_event, (CarpEvent.host_id == latest_event.c.host_id) & (CarpEvent.detected_at == latest_event.c.at)
                )
            )
        ).all()
    }

    out.family("opnexus_hosts", "Number of managed firewalls.")
    out.sample("opnexus_hosts", len(hosts))
    out.family("opnexus_host_enabled", "1 if monitoring of the host is enabled.")
    out.family("opnexus_host_up", "1 if the host answered the resource sampler within the last 3 minutes.")
    out.family("opnexus_host_last_sample_timestamp_seconds", "Unix time of the last successful resource sample.")
    out.family("opnexus_host_memory_used_percent", "Memory in use, percent (last sample).")
    out.family("opnexus_host_load1", "1-minute load average (last sample).")
    out.family("opnexus_host_disk_used_percent", "Fullest disk, percent (last sample).")
    out.family("opnexus_host_swap_used_percent", "Swap in use, percent (last sample; absent without swap).")
    out.family("opnexus_host_gateway_up", "1 if the gateway is not down (online, degraded or not monitored), 0 if OPNsense reports it down.")
    out.family("opnexus_host_gateway_loss_percent", "Packet loss to the gateway monitor address, percent (last sample).")
    out.family("opnexus_host_gateway_delay_seconds", "Round-trip time to the gateway monitor address (last sample).")
    out.family("opnexus_host_gateway_stddev_seconds", "Round-trip time deviation to the gateway monitor address (last sample).")
    out.family("opnexus_host_service_running", "1 if a watched service (Settings > Notifications) runs, 0 if it is stopped (last sample).")
    out.family("opnexus_host_api_rights_missing", "1 if the firewall refused a side reading (read=gateways, services, swap, cpu) because the API key lacks the right (last sample); absent otherwise.")
    configured = (await notification_settings_service.get_settings(db)).service_watchlist
    watchlist = set(DEFAULT_SERVICE_WATCHLIST if configured is None else configured)
    out.family("opnexus_host_carp_master", "1 if the host's last observed CARP role is MASTER, 0 if BACKUP; absent if unknown.")
    for host in hosts:
        labels = {"host": host.name, "cluster": host.cluster_name or ""}
        sample = samples.get(host.id)
        up = bool(host.enabled and sample is not None and now - sample.sampled_at <= STALE_AFTER)
        out.sample("opnexus_host_enabled", 1 if host.enabled else 0, **labels)
        out.sample("opnexus_host_up", 1 if up else 0, **labels)
        if sample is not None:
            out.sample("opnexus_host_last_sample_timestamp_seconds", sample.sampled_at.timestamp(), **labels)
            for name, value in (
                ("opnexus_host_memory_used_percent", sample.mem_used_pct),
                ("opnexus_host_load1", sample.load_avg_1m),
                ("opnexus_host_disk_used_percent", sample.disk_used_pct),
            ):
                if value is not None:
                    out.sample(name, value, **labels)
        if sample is not None:
            raw = sample.raw or {}
            if raw.get("swap_used_pct") is not None:
                out.sample("opnexus_host_swap_used_percent", raw["swap_used_pct"], **labels)
            for gw in gateway_health_service.from_compact(raw.get("gateways")):
                gw_labels = {**labels, "gateway": gw.name}
                out.sample("opnexus_host_gateway_up", 0 if gw.state == "offline" else 1, **gw_labels)
                for name, value, factor in (
                    ("opnexus_host_gateway_loss_percent", gw.loss, 1), ("opnexus_host_gateway_delay_seconds", gw.delay, 0.001),
                    ("opnexus_host_gateway_stddev_seconds", gw.stddev, 0.001),
                ):
                    if value is not None:
                        out.sample(name, round(value * factor, 6), **gw_labels)
            for read in sorted(str(r) for r in raw.get("denied") or []):
                out.sample("opnexus_host_api_rights_missing", 1, **labels, read=read)
            for key, running in sorted((raw.get("services") or {}).items()):
                if key.split("/")[0] in watchlist:
                    out.sample("opnexus_host_service_running", running, **labels, service=key.split("/")[0], instance=key.split("/", 1)[1] if "/" in key else None)
        if carp_state.get(host.id) in ("MASTER", "BACKUP"):
            out.sample("opnexus_host_carp_master", 1 if carp_state[host.id] == "MASTER" else 0, **labels)

    out.family("opnexus_host_compliance_score", "Security posture score 0-100 of the last check (absent if never checked).")
    out.family("opnexus_host_compliance_findings", "Failed security checks of the last check, by severity.")
    results = {r.host_id: r for r in (await db.scalars(select(ComplianceResult))).all()}
    for host in hosts:
        row = results.get(host.id)
        if row is None or row.score is None:
            continue
        labels = {"host": host.name, "cluster": host.cluster_name or ""}
        out.sample("opnexus_host_compliance_score", row.score, **labels)
        for severity, count in compliance_service.counts(row.findings).items():
            out.sample("opnexus_host_compliance_findings", count, severity=severity, **labels)

    await _render_naming(out, db, hosts, now)
    await _render_baselines(out, db, hosts, now)
    await _render_governance(out, db)

    out.family("opnexus_pending_actions", "Deployments and operations that need attention, by kind and status.")
    counts: dict[tuple[str, str], int] = {}
    for action in await collect_pending_actions(db):
        counts[(action.kind, action.status)] = counts.get((action.kind, action.status), 0) + 1
    for (kind, status), count in sorted(counts.items()):
        out.sample("opnexus_pending_actions", count, kind=kind, status=status)

    out.family("opnexus_problems_open", "Open problems known to the notification engine, by type.")
    rows = (
        await db.execute(
            select(NotificationProblem.problem_type, func.count())
            .where(NotificationProblem.status == "open")
            .group_by(NotificationProblem.problem_type)
        )
    ).all()
    for problem_type, count in sorted(rows):
        out.sample("opnexus_problems_open", count, type=problem_type)

    out.family("opnexus_scheduled_maintenance_pending", "Scheduled maintenance jobs that have not run yet.")
    pending = await db.scalar(select(func.count()).select_from(ScheduledMaintenance).where(ScheduledMaintenance.status == "pending"))
    out.sample("opnexus_scheduled_maintenance_pending", pending or 0)

    out.family("opnexus_rollout_runs", "Fleet rollout runs by status (waiting_window, wave_running, paused, succeeded, ...).")
    for status, count in sorted((await db.execute(select(RolloutRun.status, func.count()).group_by(RolloutRun.status))).all()):
        out.sample("opnexus_rollout_runs", count, status=status)

    return out.text()
