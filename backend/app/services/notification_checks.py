"""Five detection functions, each returning {dedup_key: context} for
whatever's currently bad. Pure detection — no delivery, no state tracking
here (see notification_dedup.py for the open/resolved diffing that turns
these snapshots into actual notifications)."""
import shutil
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alias_deployment import AliasDeployment
from app.models.backup_settings import BackupSettings
from app.models.compliance_result import ComplianceResult
from app.models.host import OpnsenseHost
from app.models.host_operation import HostOperation
from app.models.category import CategoryDeployment
from app.models.fw_account import FwAccountDeployment, FwGroupDeployment
from app.models.npt import NptDeployment
from app.models.ids_profile import IdsProfileDeployment
from app.models.one_to_one_deployment import OneToOneDeployment
from app.models.outbound_nat_deployment import OutboundNatDeployment
from app.models.port_forward_deployment import PortForwardDeployment
from app.models.rule_deployment import RuleDeployment
from app.models.scheduled_maintenance import ScheduledMaintenance
from app.config import settings
from app.services import backup_store, nat_drift_service, network_drift_service, rule_drift_service
from app.services.bounded import map_bounded, results_of
from app.services.notification_dedup import Problems
from app.services.host_status_service import get_statuses
from app.services.live_certificates_service import get_live_certificates
from app.services.opnsense_client import OpnsenseAPIError

# (deployment_type, model, id_attr) — same shape audit_service.py's mapping
# uses, so a revert_failed row can point back at the underlying entity.
_DEPLOYMENT_MODELS = [
    ("rule", RuleDeployment, "rule_id"),
    ("alias", AliasDeployment, "alias_id"),
    ("port_forward", PortForwardDeployment, "port_forward_id"),
    ("outbound_nat", OutboundNatDeployment, "outbound_nat_id"),
    ("one_to_one", OneToOneDeployment, "one_to_one_id"),
    ("npt", NptDeployment, "npt_id"),
    ("category", CategoryDeployment, "category_id"),
    ("ids_profile", IdsProfileDeployment, "profile_id"),
    ("fw_group", FwGroupDeployment, "fw_group_id"),
    ("fw_account", FwAccountDeployment, "fw_account_id"),
]


async def _enabled_hosts(db: AsyncSession) -> list[OpnsenseHost]:
    result = await db.execute(select(OpnsenseHost).where(OpnsenseHost.enabled.is_(True)))
    return list(result.scalars().all())


async def check_host_offline(db: AsyncSession) -> dict[str, dict]:
    hosts = await _enabled_hosts(db)
    statuses = await get_statuses(hosts)
    problems: dict[str, dict] = {}
    for host in hosts:
        info = statuses.get(host.id, {})
        if info.get("status") != "offline":
            continue
        problems[str(host.id)] = {
            "host_id": str(host.id),
            "host_name": host.name,
            "detail": info.get("status_detail"),
        }
    return problems


async def check_certificates(db: AsyncSession) -> dict[str, dict]:
    hosts = await _enabled_hosts(db)
    problems = Problems()
    for host, certs in zip(hosts, await map_bounded(get_live_certificates, hosts)):
        if isinstance(certs, OpnsenseAPIError):
            # Unreachable — already reported by check_host_offline, no need
            # to double-report it here as a certificate problem. Its open
            # certificate problems stay as they are (not evaluable now).
            problems.preserve_prefixes.add(f"{host.id}:")
            continue
        if isinstance(certs, BaseException):
            raise certs
        for cert in certs:
            if cert.status not in ("expiring_soon", "expired"):
                continue
            key = f"{host.id}:{cert.uuid}"
            problems[key] = {
                "host_id": str(host.id),
                "host_name": host.name,
                "cert_descr": cert.descr,
                "common_name": cert.common_name,
                "status": cert.status,
                "days_until_expiry": cert.days_until_expiry,
            }
    return problems


async def check_rule_drift(db: AsyncSession) -> dict[str, dict]:
    hosts = await _enabled_hosts(db)
    by_cluster: dict[str, list[OpnsenseHost]] = defaultdict(list)
    for host in hosts:
        if host.cluster_name:
            by_cluster[host.cluster_name].append(host)

    problems = Problems()
    clusters = [(name, members) for name, members in by_cluster.items() if len(members) >= 2]
    drifts = results_of(await map_bounded(lambda c: rule_drift_service.compute_cluster_drift_with_reachable(c[1]), clusters, 4))
    for (cluster_name, cluster_hosts), (rows, reachable) in zip(clusters, drifts):
        names_by_id = {h.id: h.name for h in cluster_hosts}
        if len(reachable) < 2:
            # A member is down (reboot/update): drift cannot be judged, so keep
            # what is open instead of resolving it and re-opening it later.
            problems.preserve_prefixes.add(f"{cluster_name}:")
            continue
        for row in rows:
            key = f"{cluster_name}:{row['fingerprint']}"
            present_names = sorted(names_by_id[hid] for hid in row["present_on"])
            missing_names = sorted(
                names_by_id[hid] for hid in row["reachable_host_ids"] - row["present_on"]
            )
            problems[key] = {
                "cluster_name": cluster_name,
                "description": row["sample"].description,
                "present_on": present_names,
                "missing_from": missing_names,
            }
    return problems


_NAT_TYPE_LABELS = {"port_forward": "Port-Forward", "one_to_one": "1:1-NAT", "npt": "NPTv6", "outbound_nat": "Outbound-NAT"}


async def check_nat_drift(db: AsyncSession) -> dict[str, dict]:
    hosts = await _enabled_hosts(db)
    by_cluster: dict[str, list[OpnsenseHost]] = defaultdict(list)
    for host in hosts:
        if host.cluster_name:
            by_cluster[host.cluster_name].append(host)

    problems = Problems()
    clusters = [(name, members) for name, members in by_cluster.items() if len(members) >= 2]

    async def drifts_of(cluster):   # the types one after the other: a firewall is not asked four things at once
        return [await nat_drift_service.compute_cluster_drift_with_reachable(cluster[1], nat_type) for nat_type in _NAT_TYPE_LABELS]

    for (cluster_name, cluster_hosts), drifts in zip(clusters, results_of(await map_bounded(drifts_of, clusters, 4))):
        names_by_id = {h.id: h.name for h in cluster_hosts}
        for nat_type, (rows, reachable) in zip(_NAT_TYPE_LABELS, drifts):
            if len(reachable) < 2:
                problems.preserve_prefixes.add(f"{cluster_name}:{nat_type}:")
                continue
            for row in rows:
                key = f"{cluster_name}:{nat_type}:{row['fingerprint']}"
                present_names = sorted(names_by_id[hid] for hid in row["present_on"])
                missing_names = sorted(
                    names_by_id[hid] for hid in row["reachable_host_ids"] - row["present_on"]
                )
                problems[key] = {
                    "cluster_name": cluster_name,
                    "nat_type": _NAT_TYPE_LABELS[nat_type],
                    "description": row["sample"].get("descr") or row["sample"].get("description"),
                    "present_on": present_names,
                    "missing_from": missing_names,
                }
    return problems


_NETWORK_LABELS = {
    "interfaces": "Schnittstelle", "vlans": "VLAN", "vips": "Virtuelle IP", "gateways": "Gateway", "routes": "Route",
    "dns_hosts": "DNS-Eintrag", "dhcp_hosts": "DHCP-Host", "kea_subnets": "DHCP-Subnetz", "kea_reservations": "DHCP-Reservierung",
    "dhcp_ranges": "DHCP-Bereich", "dhcp_service": "DHCP-Dienst", "dns_forwards": "DNS-Weiterleitung",
    "kea_ha": "Kea-HA",
}


_SYNC_OVERDUE_HINT = "Der Partner hat die Änderung noch nicht bekommen: OPNsense gleicht nur ab, wenn jemand den Abgleich auslöst. In OPNexus unter Netzwerk › Abgleich oder auf der DNS-Seite „Jetzt mit dem Partner abgleichen“ wählen."      # 1.46: the person who reads the alarm is told what to do (the trigger of ha_sync_restart_service)


async def check_network_drift(db: AsyncSession) -> dict[str, dict]:
    hosts = await _enabled_hosts(db)
    by_cluster: dict[str, list[OpnsenseHost]] = defaultdict(list)
    for host in hosts:
        if host.cluster_name:
            by_cluster[host.cluster_name].append(host)

    problems = Problems()
    grace_hours = int(network_drift_service.grace_period().total_seconds() // 3600)
    # The comparison state (P2-02) belongs to clusters that still have two active nodes; the state of every other cluster is dropped.
    await network_drift_service.purge_clusters(db, {name for name, members in by_cluster.items() if len(members) >= 2})
    for cluster_name, cluster_hosts in by_cluster.items():
        if len(cluster_hosts) < 2:
            continue
        differences, compared, _unreachable = await network_drift_service.compute_cluster(cluster_hosts, db, persist=True)
        if len(compared) < 2:
            # Not evaluable right now (a node is down, which check_host_offline reports): keep what is open.
            problems.preserve_prefixes.add(f"{cluster_name}:")
            continue
        for row in differences:
            if row["status"] == "sync_pending":
                continue   # only on a node that receives this section by HA sync: the next sync evens it out, no alarm (WP-10)
            key = f"{cluster_name}:{row['category']}:{row['key']}"
            if row["status"] == "sync_overdue":
                status = f"Sync steht seit über {grace_hours} h aus"   # Q7-04: the sync did not even it out within the grace period
            else:
                status = "fehlt auf einem Knoten" if row["status"] == "missing" else "Einstellungen weichen ab"
            problems[key] = {
                "cluster_name": cluster_name,
                "object": f"{_NETWORK_LABELS.get(row['category'], row['category'])} {row['key']}",
                "status": status,
                "present_on": row["present_on"],
                "missing_from": row["missing_from"],
            }
            if row["status"] == "sync_overdue":
                problems[key]["hinweis"] = _SYNC_OVERDUE_HINT
    return problems


async def check_revert_failed(db: AsyncSession) -> dict[str, dict]:
    problems: dict[str, dict] = {}
    for deployment_type, model, id_attr in _DEPLOYMENT_MODELS:
        result = await db.execute(select(model).where(model.status == "revert_failed"))
        for deployment in result.scalars().all():
            host = await db.get(OpnsenseHost, deployment.host_id)
            key = f"{deployment_type}:{deployment.id}"
            problems[key] = {
                "deployment_type": deployment_type,
                "deployment_id": str(deployment.id),
                "entity_id": str(getattr(deployment, id_attr)),
                "host_id": str(deployment.host_id),
                "host_name": host.name if host else None,
                "message": deployment.message,
            }
    problems.update(await _cleanup_problems(db))
    from app.models.rule_order import RuleOrderChange
    for change in (await db.scalars(select(RuleOrderChange).where(RuleOrderChange.status == "revert_failed"))).all():
        host = await db.get(OpnsenseHost, change.host_id)
        problems[f"rule_order:{change.id}"] = {
            "deployment_type": "rule_order", "deployment_id": str(change.id), "entity_id": change.rule_uuid,
            "host_id": str(change.host_id), "host_name": host.name if host else None, "rule": change.description,
            "message": change.message,
            "hinweis": "Reihenfolge: Das automatische Zurücksetzen einer verschobenen Regel ist fehlgeschlagen. "
                       "Die Reihenfolge auf der Firewall prüfen und in OPNexus erneut zurücknehmen.",
        }
    return problems


_BLOCKLIST_EXPIRY_HINT = ("Eine abgelaufene Sperre ließ sich auf dieser Firewall nicht aufheben, die Adresse ist dort weiter gesperrt. OPNexus versucht es "
                          "weiter. Unter Sperrliste und beim Alias OPNexus_Blocklist nachsehen; ein offener oder fehlgeschlagener Rollout muss zuerst erledigt werden.")


async def check_blocklist_expiry(db: AsyncSession) -> dict[str, dict]:
    """1.48: an expired block the expiry job could not lift on a firewall after several tries (``blocklist_service``). One problem per firewall;
    it closes when the address is off that firewall (or listed again)."""
    from app.models.blocklist import BlocklistSettings
    from app.services import blocklist_service
    row = await db.get(BlocklistSettings, 1, populate_existing=True)
    problems: dict[str, dict] = {}
    if row is None or not row.expired:
        return problems
    for host_id, entry in (row.failures or {}).items():
        if entry.get("count", 0) < blocklist_service.NOTIFY_AFTER:
            continue
        host = await db.get(OpnsenseHost, uuid.UUID(host_id))
        if host is None or not host.enabled:
            continue
        deployment = await db.scalar(select(AliasDeployment).where(AliasDeployment.alias_id == row.alias_id, AliasDeployment.host_id == host.id))
        held = blocklist_service.may_hold(deployment, set(row.expired)) if deployment is not None else set()
        if held:
            problems[host_id] = {"host_id": host_id, "host_name": host.name, "adressen": sorted(held), "versuche": entry["count"],
                                 "seit": entry.get("since"), "message": entry.get("reason"), "hinweis": _BLOCKLIST_EXPIRY_HINT}
    return problems


# Rule cleanup (1.31) states that need a human: the automatic revert failed, or a run ended half-way.
_CLEANUP_STILL_CHANGED = ("revert_failed", "unknown", "disabling", "disabled", "failed")


async def _cleanup_problems(db: AsyncSession) -> dict[str, dict]:
    """Rule cleanups whose automatic revert failed (per rule that could not be switched back) and runs stuck in
    ``partial``/``apply_failed`` (a decision is needed before the window ends), plus delete/restore runs with an
    unresolved item. Same ``revert_failed`` alert as the deployments. Keys: ``rule_cleanup:<item id>`` for one rule,
    ``rule_cleanup_op:<operation id>`` for a whole run, so one open problem is one message."""
    from app.models.rule_cleanup import RuleCleanupItem, RuleCleanupOperation

    problems: dict[str, dict] = {}
    operations = (await db.scalars(select(RuleCleanupOperation).where(
        RuleCleanupOperation.status.in_(("revert_failed", "partial", "apply_failed", "failed"))))).all()
    for op in operations:
        items = list((await db.scalars(select(RuleCleanupItem).where(RuleCleanupItem.operation_id == op.id)
                                       .order_by(RuleCleanupItem.seq))).all())
        host = await db.get(OpnsenseHost, op.host_id)
        base = {
            "deployment_type": "rule_cleanup", "deployment_id": str(op.id), "host_id": str(op.host_id),
            "host_name": host.name if host else None, "operation": op.kind, "operation_status": op.status,
        }
        if op.status == "revert_failed":
            stuck = [i for i in items if i.state in _CLEANUP_STILL_CHANGED]
            for item in stuck:
                member = await db.get(OpnsenseHost, item.host_id)
                problems[f"rule_cleanup:{item.id}"] = {
                    **base, "entity_id": item.rule_uuid, "host_id": str(item.host_id),
                    "host_name": member.name if member else None, "rule": item.description, "item_state": item.state,
                    "message": item.message or op.message,
                    "hinweis": "Bereinigung: Die Regel konnte nicht automatisch zurückgesetzt werden und ist möglicherweise "
                               "noch geändert. Auf der Firewall prüfen und in OPNexus „Erneut zurücknehmen“ wählen.",
                }
            if not stuck:
                problems[f"rule_cleanup_op:{op.id}"] = {**base, "entity_id": str(op.id), "message": op.message,
                    "hinweis": "Bereinigung: Das automatische Zurücknehmen ist fehlgeschlagen. Zustand der Firewall prüfen."}
        elif op.status in ("partial", "apply_failed"):
            problems[f"rule_cleanup_op:{op.id}"] = {
                **base, "entity_id": str(op.id), "message": op.message,
                "regeln": ", ".join(i.rule_uuid for i in items if i.state in ("failed", "unknown")) or None,
                "hinweis": "Bereinigung nur teilweise ausgeführt (oder das Anwenden ist fehlgeschlagen). Bestätigen ist gesperrt; "
                           "jetzt zurücknehmen oder die automatische Rücknahme am Fristende abwarten.",
            }
        elif op.kind in ("delete", "restore"):
            for item in (i for i in items if i.state == "unknown"):
                member = await db.get(OpnsenseHost, item.host_id)
                problems[f"rule_cleanup:{item.id}"] = {
                    **base, "entity_id": item.rule_uuid, "host_id": str(item.host_id),
                    "host_name": member.name if member else None, "rule": item.description, "item_state": item.state,
                    "message": item.message or op.message,
                    "hinweis": "Bereinigung: Der Ausgang beim Löschen/Wiederherstellen ist unklar. Mit „Erneut prüfen“ nachlesen.",
                }
    return problems


async def check_carp_health(db: AsyncSession) -> dict[str, dict]:
    hosts = await _enabled_hosts(db)
    by_cluster: dict[str, list[OpnsenseHost]] = defaultdict(list)
    for host in hosts:
        if host.cluster_name:
            by_cluster[host.cluster_name].append(host)

    problems: dict[str, dict] = {}
    for cluster_name, cluster_hosts in by_cluster.items():
        if len(cluster_hosts) < 2:
            continue
        statuses = await get_statuses(cluster_hosts)
        online = [h for h in cluster_hosts if statuses.get(h.id, {}).get("status") == "online"]
        if len(online) < 2:
            # Can't tell split-brain from a simple outage with only one
            # reachable node — check_host_offline already reports that case.
            continue
        masters = [h for h in online if statuses.get(h.id, {}).get("carp_status") == "MASTER"]
        if len(masters) == 2:
            key = f"{cluster_name}:split_brain"
            problems[key] = {
                "cluster_name": cluster_name,
                "condition": "split_brain",
                "host_names": sorted(h.name for h in online),
            }
        elif len(masters) == 0:
            key = f"{cluster_name}:no_master"
            problems[key] = {
                "cluster_name": cluster_name,
                "condition": "no_master",
                "host_names": sorted(h.name for h in online),
            }
        problems.update(_carp_vip_problems(cluster_name, online, statuses, split_brain=len(masters) == 2))
    return problems


def _carp_vip_problems(cluster_name: str, online: list[OpnsenseHost], statuses: dict, split_brain: bool) -> dict[str, dict]:
    """Per-VHID checks. The host-level role is "MASTER" as soon as one VIP is, so a VIP that is down on a
    node (a node without the VIP never advertises it, the peer takes it over) looks healthy in the totals."""
    problems: dict[str, dict] = {}
    for host in online:
        vips = statuses.get(host.id, {}).get("carp_vips") or {}
        down = sorted(v for v, state in vips.items() if state not in ("MASTER", "BACKUP"))
        if down:
            problems[f"{cluster_name}:vip_down:{host.name}"] = {
                "cluster_name": cluster_name, "condition": "vip_down", "host_names": [host.name], "vhids": down,
            }
        # One node MASTER on some VHIDs and BACKUP on others: a partial failover. Already covered by the
        # split-brain alert when both nodes hold a MASTER.
        if not split_brain and {"MASTER", "BACKUP"} <= set(vips.values()):
            problems[f"{cluster_name}:role_mismatch:{host.name}"] = {
                "cluster_name": cluster_name, "condition": "role_mismatch", "host_names": [host.name],
                "vhids": sorted(v for v, state in vips.items() if state == "MASTER"),
            }
    return problems


async def check_maintenance_unknown(db: AsyncSession) -> dict[str, dict]:
    result = await db.execute(select(HostOperation).where(HostOperation.status == "unknown"))
    problems: dict[str, dict] = {}
    for operation in result.scalars().all():
        problems[str(operation.id)] = {
            "operation_id": str(operation.id),
            "host_id": str(operation.host_id),
            "host_name": operation.host_name,
            "action": operation.action,
            "message": operation.message,
        }
    return problems


async def check_fleet_jobs(db: AsyncSession) -> dict[str, dict]:
    """Open while a plugin job stands still for a human: paused (a firewall failed, a wave ended, the plan wants a look) or an item whose
    outcome is unclear / that could not be taken back. Key = job id. It shares the switch of the unclear maintenance result."""
    from app.models.fleet_job import FleetJob, FleetJobItem
    from app.services import fleet_job_runner as runner
    problems: dict[str, dict] = {}
    for job in (await db.scalars(select(FleetJob).where(FleetJob.status == "paused"))).all():
        items = (await db.scalars(select(FleetJobItem).where(FleetJobItem.job_id == job.id))).all()
        attention = sorted(i.host_name for i in items if i.status in runner.ATTENTION)
        problems[str(job.id)] = {
            "job_id": str(job.id), "plugin": (job.subject or {}).get("plugin"), "action": job.kind,
            "reason": job.pause_reason, "host_names": attention or sorted(i.host_name for i in items if i.status in runner.OPEN)[:8],
        }
    return problems


async def check_carp_auto_revert_failed(db: AsyncSession) -> dict[str, dict]:
    from app.models.carp_maintenance_window import CarpMaintenanceWindow

    result = await db.execute(select(CarpMaintenanceWindow).where(CarpMaintenanceWindow.status == "revert_failed"))
    problems: dict[str, dict] = {}
    for window in result.scalars().all():
        problems[str(window.id)] = {
            "window_id": str(window.id),
            "host_id": str(window.host_id),
            "host_name": window.host_name,
            "message": window.message,
        }
    return problems


# A failed (or skipped: its creator lost the right) scheduled run never turns "fixed" by itself, so it is reported as an event:
# open for this long after its planned time, then closed without a "resolved" message
# (see notification_service._NO_RESOLVED_NOTICE).
SCHEDULED_FAILURE_WINDOW = timedelta(days=3)


async def check_scheduled_maintenance_failed(db: AsyncSession) -> dict[str, dict]:
    since = datetime.now(timezone.utc) - SCHEDULED_FAILURE_WINDOW
    result = await db.execute(
        select(ScheduledMaintenance).where(
            ScheduledMaintenance.status.in_(("failed", "skipped")), ScheduledMaintenance.run_at >= since
        )
    )
    problems: dict[str, dict] = {}
    for sched in result.scalars().all():
        problems[str(sched.id)] = {
            "schedule_id": str(sched.id),
            "host_id": str(sched.host_id),
            "host_name": sched.host_name,
            "action": sched.action,
            "run_at": sched.run_at.isoformat(),
            "message": (sched.result or {}).get("error"),
        }
    return problems


async def check_backup_stale(db: AsyncSession) -> dict[str, dict]:
    """Scheduled backups are on but a host has no recent one: three missed intervals
    (at least 6 hours) cover a reboot or a short outage without crying wolf."""
    cfg = await db.get(BackupSettings, 1)
    if cfg is not None and not cfg.scheduled_enabled:
        return {}
    interval = cfg.interval_hours if cfg is not None else 24
    limit = timedelta(hours=max(3 * interval, 6))
    now = datetime.now(timezone.utc)
    problems: dict[str, dict] = {}
    for host in await _enabled_hosts(db):
        snapshots = backup_store.list_snapshots(host.id)
        newest = snapshots[0]["created_at"] if snapshots else None
        if (newest is None and now - host.created_at > limit) or (newest is not None and now - newest > limit):
            problems[str(host.id)] = {
                "host_id": str(host.id), "host_name": host.name,
                "last_backup": newest.isoformat() if newest else "noch nie",
            }
    return problems


async def check_backup_offsite(db: AsyncSession) -> dict[str, dict]:
    cfg = await db.get(BackupSettings, 1)
    if cfg is None or not cfg.offsite_enabled or not cfg.last_offsite_error:
        return {}
    return {"offsite": {"message": cfg.last_offsite_error}}


async def check_git_export_failed(db: AsyncSession) -> dict[str, dict]:
    """1.47 A-11: one problem per firewall that the Git export could not write (key: the firewall id), one for a run that could not start ("run") and one
    for a push that failed ("push"). Only while the export is on. The context holds a fixed sentence per error code: never a value, an address or git's own text."""
    from app.models.git_export import GitExportSettings, GitExportState
    from app.services import git_export_service as ge
    cfg = await db.get(GitExportSettings, 1)
    if cfg is None or not cfg.enabled:
        return {}
    problems: dict[str, dict] = {}
    hosts = {h.id: h for h in await _enabled_hosts(db)}
    for state in (await db.scalars(select(GitExportState))).all():
        host = hosts.get(state.host_id)
        if host is not None and state.last_error:
            problems[str(host.id)] = {"host_id": str(host.id), "host_name": host.name, "message": ge.MESSAGES_DE.get(state.last_error, ge.MESSAGES_DE["commit_failed"])}
    for key, code in (("run", cfg.last_error), ("push", cfg.last_push_error)):
        if code:
            problems[key] = {"host_name": None, "message": ge.MESSAGES_DE.get(code, ge.MESSAGES_DE["push_failed"])}
    return problems


async def check_compliance(db: AsyncSession) -> dict[str, dict]:
    """Critical and high findings of the last security check, one problem per (host, check); resolved when it passes."""
    from app.services import compliance_service as cs
    hosts = {h.id: h for h in await _enabled_hosts(db)}
    problems: dict[str, dict] = {}
    for row in (await db.scalars(select(ComplianceResult))).all():
        host = hosts.get(row.host_id)
        if host is None or row.error:
            continue
        for finding in row.findings:
            if finding["passed"] is False and finding["severity"] in ("critical", "high"):
                params = finding.get("params") or {}
                problems[f"{host.id}:{finding['id']}"] = {
                    "host_id": str(host.id), "host_name": host.name, "check": finding["id"],
                    "befund": cs.TITLES_DE.get(finding["id"], finding["id"]),
                    "schweregrad": cs.SEVERITIES_DE[finding["severity"]],
                    "beispiele": ", ".join(params.get("examples", [])) or None,
                }
    return problems


# ── Rollouts (1.25) ─────────────────────────────────────────────────────────

def _short(detail) -> str | None:
    if not detail:
        return None
    parts = []
    for key, value in detail.items():
        if isinstance(value, list):
            value = ", ".join(str(v) for v in value[:8])
        parts.append(f"{key}: {value}")
    return "; ".join(parts)[:500]


async def check_rollout_paused(db: AsyncSession) -> dict[str, dict]:
    """Open while a rollout run stands still waiting for a human (gate, failed host, window gone...)."""
    from app.models.rollout import RolloutRun
    problems: dict[str, dict] = {}
    for run in (await db.scalars(select(RolloutRun).where(RolloutRun.status == "paused"))).all():
        wave = next((w.label for w in run.waves if w.index == run.current_wave), None)
        problems[str(run.id)] = {
            "run_id": str(run.id), "plan": run.plan_name, "grund": run.pause_reason, "welle": wave,
            "zielversion": run.target_version, "details": _short(run.pause_detail),
        }
    return problems


ROLLOUT_START_FAILURE_WINDOW = timedelta(days=3)


async def check_rollout_start_failed(db: AsyncSession) -> dict[str, dict]:
    """An automatic start at a window occurrence did not happen (event: closed without a 'resolved' notice)."""
    from app.models.rollout import RolloutPlan
    since = datetime.now(timezone.utc) - ROLLOUT_START_FAILURE_WINDOW
    problems: dict[str, dict] = {}
    for plan in (await db.scalars(select(RolloutPlan).where(RolloutPlan.auto_start_error.is_not(None)))).all():
        error = plan.auto_start_error or {}
        at = datetime.fromisoformat(error["at"]) if error.get("at") else None
        if at is None or at < since:
            continue
        problems[f"{plan.id}:{error.get('occurrence')}"] = {
            "plan_id": str(plan.id), "plan": plan.name, "grund": error.get("code"), "termin": error.get("occurrence"),
            "details": _short(error.get("params")),
        }
    return problems


# ── Four-eyes approval (R18, 1.43) ──────────────────────────────────────────

# Only the tables are read here (approval_requests/items/settings, audit_events), never the approval service: the check must keep
# working whatever happens to the code that decides or executes a request. Nothing of the stored call (path, query, body, preview)
# goes into a message: object kind, name, firewalls, who asked, the comment of the person.
APPROVAL_COMMENT_LIMIT = 200
APPROVALS_DISABLED_WINDOW = timedelta(days=3)


def clean_comment(text: str | None) -> str | None:
    """A comment as plain text for a message: no control characters, one line, at most 200 characters."""
    flat = " ".join("".join(ch if ch.isprintable() else " " for ch in (text or "")).split())
    if not flat:
        return None
    return flat if len(flat) <= APPROVAL_COMMENT_LIMIT else flat[: APPROVAL_COMMENT_LIMIT - 1] + "…"


async def _approval_duty_on(db: AsyncSession) -> bool:
    from app.models.approval import ApprovalSettings
    row = await db.get(ApprovalSettings, 1)
    return row is not None and row.mode != "off"


async def _approval_context(db: AsyncSession, request, names: dict) -> dict:
    from app.models.approval import ApprovalItem
    items = list((await db.scalars(select(ApprovalItem).where(ApprovalItem.request_id == request.id)
                                   .order_by(ApprovalItem.position))).all())
    params = (request.summary or {}).get("params") or {}
    first = items[0] if items else None
    firewalls = sorted({names[h] for h in (request.host_ids or []) if h in names})
    return {
        "request_id": str(request.id),
        "object_kind": first.object_kind if first else None,
        "object_name": str(params.get("name"))[:120] if params.get("name") else None,
        "action": first.action if first else None,
        "objects": len(items) if len(items) > 1 else None,
        "firewalls": firewalls,
        "requested_by": request.requested_by_name,
        "comment": clean_comment(request.comment),
        "expires_at": request.expires_at.isoformat(timespec="seconds") if request.expires_at else None,
        "status": request.status,
    }


async def check_approval_pending(db: AsyncSession) -> dict[str, dict]:
    """One problem per request that waits for a decision ("open", or "approved" for the few seconds of its execution), keyed by the
    request id. While the duty is off nothing is reported (an old row left behind must not raise an alert). Closing a request resolves
    the problem; the outcome is added by ``annotate_approval_outcomes`` so that the message says what became of it."""
    from app.models.approval import ApprovalRequest
    if not await _approval_duty_on(db):
        return {}
    rows = list((await db.scalars(select(ApprovalRequest).where(ApprovalRequest.status.in_(("open", "approved")))
                                  .order_by(ApprovalRequest.requested_at))).all())
    if not rows:
        return {}
    names = {str(h.id): h.name for h in (await db.scalars(select(OpnsenseHost))).all()}
    return {str(row.id): await _approval_context(db, row, names) for row in rows}


async def annotate_approval_outcomes(db: AsyncSession, resolved) -> None:
    """Called for the ``approval_pending`` problems that just closed: writes what became of the request into the problem
    (``outcome``, who decided, their comment), which is what the "resolved" message says instead of "resolved"."""
    from app.models.approval import END_STATUSES, ApprovalRequest
    for problem in resolved:
        try:
            request = await db.get(ApprovalRequest, uuid.UUID(problem.dedup_key))
        except ValueError:
            request = None
        outcome = request.status if request is not None and request.status in END_STATUSES else "closed"
        extra = {"outcome": outcome, "status": outcome}
        if request is not None and outcome in END_STATUSES:
            extra["decided_by"] = request.decided_by_name
            extra["decision_comment"] = clean_comment(request.decision_comment)
            extra["close_reason"] = request.close_reason
            if request.decided_at:
                extra["decided_at"] = request.decided_at.isoformat(timespec="seconds")
        problem.context = {**problem.context, **{k: v for k, v in extra.items() if v is not None}}


async def check_approvals_disabled(db: AsyncSession) -> dict[str, dict]:
    """Event: somebody switched the approval duty off or made it weaker (the audit entry ``approval_settings``/``edit`` with a non-empty
    ``details.weakened``: switched_off, mode_lowered, hosts_removed, areas_removed (with the area keys in ``details.areas_removed``), non_approvers, self_approval; entries from before that list existed
    count when ``changes.mode.new == "off"``). Reported for 3 days after the entry and then closed without a "resolved" message
    (notification_service._NO_RESOLVED_NOTICE). Not behind the switch of the approval messages: whoever can mute those must not be
    able to weaken the duty unseen (F2)."""
    from app.models.audit import AuditEvent
    since = datetime.now(timezone.utc) - APPROVALS_DISABLED_WINDOW
    rows = (await db.scalars(select(AuditEvent).where(
        AuditEvent.kind == "approval_settings", AuditEvent.action == "edit", AuditEvent.created_at >= since,
    ).order_by(AuditEvent.created_at))).all()
    problems: dict[str, dict] = {}
    for event in rows:
        details = event.details or {}
        mode = (details.get("changes") or {}).get("mode") or {}
        weakened = list(details.get("weakened") or ([] if "weakened" in details else (["switched_off"] if mode.get("new") == "off" else [])))
        if not weakened:
            continue
        problems[str(event.id)] = {
            "changed_by": event.actor,
            "at": event.created_at.isoformat(timespec="seconds"),
            "previous_mode": mode.get("old"),
            "withdrawn": len(details.get("withdrawn") or []) or None,
            "weakened": weakened,
            "switched_off": "switched_off" in weakened,
            **({"areas_removed": [a for a in details.get("areas_removed") or [] if isinstance(a, str)][:20]} if "areas_removed" in weakened else {}),
        }
    return problems


ALARM_MUTE_WINDOW = timedelta(hours=24)
ALARM_MUTE_REASON_LIMIT = 200


async def check_alarm_mutes(db: AsyncSession) -> dict[str, dict]:
    """Event (P12 M-2): somebody muted a firewall or lifted a mute (the audit entries ``notification``/``alarm_mute`` and ``alarm_unmute``,
    written by routers/notifications.py). A mute silences a firewall, so setting and lifting it is announced on the channels like every other
    alarm: reported for 24 hours after the entry and then closed without a "resolved" message (notification_service._NO_RESOLVED_NOTICE). The
    type is in NEVER_MUTED and carries no ``host_id``, so no mute can hold this message back. Not behind a switch of the settings, and read
    from the audit trail only (the same reason as ``check_approvals_disabled``)."""
    from app.models.audit import AuditEvent
    since = datetime.now(timezone.utc) - ALARM_MUTE_WINDOW
    rows = (await db.scalars(select(AuditEvent).where(
        AuditEvent.kind == "notification", AuditEvent.action.in_(("alarm_mute", "alarm_unmute")), AuditEvent.status == "accepted",
        AuditEvent.created_at >= since,
    ).order_by(AuditEvent.created_at))).all()
    problems: dict[str, dict] = {}
    for event in rows:
        details = event.details or {}
        problems[str(event.id)] = {
            "action": "muted" if event.action == "alarm_mute" else "unmuted",
            "host_name": event.host_name,
            "by": event.actor,
            "at": event.created_at.isoformat(timespec="seconds"),
            "until": details.get("until"),
            "problem_types": list(details.get("problem_types") or []),
            "reason": (str(details.get("reason"))[:ALARM_MUTE_REASON_LIMIT] if details.get("reason") else None),
        }
    return problems


def server_disk_usage() -> tuple[float, int, int] | None:
    """(used %, used bytes, total bytes) of the file system that holds OPNexus' Docker volumes, measured on the
    firewall-backup volume the backend mounts (in a standard installation the database lives on the same disk)."""
    try:
        usage = shutil.disk_usage(settings.opnsense_backup_dir)
    except OSError:
        return None
    if not usage.total:
        return None
    return usage.used * 100.0 / usage.total, usage.used, usage.total


async def check_server_disk(db: AsyncSession) -> dict[str, dict]:
    """The disk OPNexus itself runs on. A full disk stops PostgreSQL and with it every other alert, so this one
    warns while there is still room. Only the leader checks (the loop runs only there)."""
    from app.services import notification_settings_service
    cfg = await notification_settings_service.get_settings(db)
    measured = server_disk_usage()
    if measured is None:
        unknown = Problems()
        unknown.preserve_prefixes.add("server")  # not measurable this round: leave an open problem as it is
        return unknown
    pct, used, total = measured
    if pct < cfg.server_disk_threshold_pct:
        return {}
    return {"server": {
        "belegt_prozent": round(pct, 1), "schwelle_prozent": cfg.server_disk_threshold_pct,
        "frei_gb": round((total - used) / 1e9, 1), "gesamt_gb": round(total / 1e9, 1),
        "hinweis": "Platz schaffen (z. B. alte Images mit 'docker image prune', Log-Obergrenze unter Einstellungen › Log-Erfassung senken) "
                   "oder die Platte vergrößern. Läuft sie voll, bleibt die Datenbank stehen.",
    }}


async def check_guarded_change_attention(db: AsyncSession) -> dict[str, dict]:
    """Guarded Change (alpha): a rollback past its deadline that the firewall has not proven ("overdue"), and a conflict or
    failure that still holds the write lock because nobody resolved it with proof (an acknowledgement is not enough)."""
    from app.models.guarded_change import GuardedChangeOperation
    rows = (await db.scalars(select(GuardedChangeOperation).where(GuardedChangeOperation.holds_lock.is_(True)))).all()
    problems: dict[str, dict] = {}
    for op in rows:
        if op.state == "overdue":
            hint = 'Guarded Change: Frist überschritten, Rückbau auf der Firewall nicht nachgewiesen. Firewall prüfen (fremde Konfigurationssperre? nicht erreichbar?).'
        elif op.state == "released":
            hint = 'Guarded Change: ohne Nachweis freigegeben, Firewall antwortet nicht. Schreibsperre bleibt bis zum Abgleich mit dem Firewall-Journal.'
        elif op.state == "done" and op.resolution != "verified":
            # also after a release without proof whose reconciliation found a conflict or failure (r5, review F2)
            hint = 'Guarded Change: Konflikt oder Fehlschlag wartet auf nachgewiesene manuelle Auflösung; die Schreibsperre der Firewall bleibt bis dahin.'
        else:
            continue
        problems[str(op.id)] = {"operation_id": str(op.id), "host_id": str(op.host_id), "host_name": op.host_name,
                                "zustand": op.state if op.state in ("overdue", "released") else (op.outcome or ""),
                                "hinweis": hint}
    # r6: firewall alarms outside a running operation - keyed by the alarm id, so a repeated poll never notifies twice
    from app.models.guarded_change import GuardedChangeAlert
    from app.services.guarded_change.alerts import ALWAYS_NOTIFY
    rows = (await db.scalars(select(GuardedChangeAlert).where(
        # an alarm of a running operation is part of its result - unless it blocks by itself (HA sync not restored) or
        # says something the result does not (ALWAYS_NOTIFY)
        (GuardedChangeAlert.phase != "during_operation") | (GuardedChangeAlert.blocks.is_(True))
        | GuardedChangeAlert.alert.in_(ALWAYS_NOTIFY),
        GuardedChangeAlert.host_id.is_not(None),          # r7 (R6R-01): a deleted firewall's rows are history only
        ((GuardedChangeAlert.blocks.is_(True)) & (GuardedChangeAlert.cleared_at.is_(None)))
        | ((GuardedChangeAlert.blocks.is_(False)) & (GuardedChangeAlert.acknowledged_at.is_(None)))))).all()
    for a in rows:
        hint = ('Guarded Change: späterer Firewall-Alarm, Schutzzustand nicht nachgewiesen. Schreibsperre bis zur erneuten Prüfung durch die Firewall.'
                if a.blocks else 'Guarded Change: späterer Firewall-Alarm (nur Hinweis).')
        problems[f"alert:{a.id}"] = {"alert_id": str(a.id), "operation_id": str(a.op_id) if a.op_id else "",
                                     "host_id": str(a.host_id), "host_name": a.host_name, "zustand": a.alert,
                                     "hinweis": hint}
    return problems


# ── Rule lifecycle (R22, docs/DESIGN-CAPACITY-LIFECYCLE.md B6) ───────────────────────────────────────────────────────────────────────
# Three problem types, all behind notification_settings.rule_lifecycle_enabled and all empty while the feature itself (governance) is off.
# Only the tables are read; what goes into a context is the rule's description, owner and ticket (text that people typed: cleaned to one
# plain line), the dates, the state and the reason CODE - the message is rendered from codes (notification_i18n.render_lifecycle).
RULE_LIFECYCLE_LIST_LIMIT = 10
TRANSIENT_ALERT_AFTER = timedelta(hours=1)     # a skip for a reason that is normal for a while (maintenance, reboot) alarms after this long


def _plain(text: str | None, limit: int = 80) -> str | None:
    flat = " ".join("".join(ch if ch.isprintable() else " " for ch in (text or "")).split())
    if not flat:
        return None
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


async def _lifecycle_on(db: AsyncSession) -> bool:
    from app.services import rule_lifecycle_store
    return await rule_lifecycle_store.is_enabled(db)


async def check_rule_review_due(db: AsyncSession) -> dict[str, dict]:
    """ONE problem for all rules whose review date is today or past (many fall due on the same day: an import, a key date): the number
    and the first ten. It closes when no rule is due any more."""
    from app.models.rule import FirewallRule
    from app.models.rule_lifecycle import RuleLifecycle
    from app.services import rule_lifecycle_store
    if not await _lifecycle_on(db):
        return {}
    rows = (await db.execute(
        select(FirewallRule.description, RuleLifecycle.owner, RuleLifecycle.review_on)
        .join(RuleLifecycle, RuleLifecycle.rule_id == FirewallRule.id)
        .where(RuleLifecycle.review_on.isnot(None), RuleLifecycle.review_on <= rule_lifecycle_store.today())
        .order_by(RuleLifecycle.review_on, FirewallRule.description))).all()
    if not rows:
        return {}
    shown = [{"name": _plain(r.description), "owner": _plain(r.owner, 60), "review_on": r.review_on.isoformat()} for r in rows[:RULE_LIFECYCLE_LIST_LIMIT]]
    return {"review": {"count": len(rows), "rules": shown, "more": len(rows) - len(shown) or None}}


async def check_rule_expiring(db: AsyncSession) -> dict[str, dict]:
    """One problem per rule whose expiry is within the warning days (or already past and not dealt with). It closes when the expiry was
    carried out (``done``), moved out of the window or removed. A rule whose expiry did NOT go through is a ``rule_expiry_problem`` instead.
    An expiry that is only a reminder (no automatic switch-off) stays open after its date until somebody moves or removes it."""
    from app.models.rule import FirewallRule
    from app.models.rule_lifecycle import PROBLEM_STATES, RuleLifecycle
    from app.services import rule_lifecycle_store
    if not await _lifecycle_on(db):
        return {}
    gov = await rule_lifecycle_store.governance(db)
    now = datetime.now(timezone.utc)
    rows = (await db.execute(
        select(RuleLifecycle, FirewallRule.description).join(FirewallRule, FirewallRule.id == RuleLifecycle.rule_id)
        .where(RuleLifecycle.expires_at.isnot(None), RuleLifecycle.expires_at <= now + timedelta(days=gov.rule_expiry_warn_days),
               RuleLifecycle.expiry_state.not_in(("done", *PROBLEM_STATES))))).all()
    return {str(row.rule_id): {
        "rule_id": str(row.rule_id), "name": _plain(description), "expires_at": row.expires_at.isoformat(timespec="seconds"),
        "auto_disable": bool(row.auto_disable), "expired": row.expires_at <= now, "owner": _plain(row.owner, 60), "ticket": _plain(row.ticket, 60)}
        for row, description in rows}


async def check_rule_expiry_problem(db: AsyncSession) -> dict[str, dict]:
    """One problem per rule whose automatic switch-off was skipped, failed or was missed (the state machine of the expiry job) - and per rule
    that was switched off but is still active on a firewall that is disabled in OPNexus (``done`` with the reason ``disabled_host``)."""
    from app.models.rule import FirewallRule
    from app.models.rule_lifecycle import PROBLEM_STATES, TRANSIENT_REASONS, RuleLifecycle
    if not await _lifecycle_on(db):
        return {}
    now = datetime.now(timezone.utc)
    rows = (await db.execute(
        select(RuleLifecycle, FirewallRule.description).join(FirewallRule, FirewallRule.id == RuleLifecycle.rule_id)
        .where(or_(RuleLifecycle.expiry_state.in_(PROBLEM_STATES),
                   and_(RuleLifecycle.expiry_state == "done", RuleLifecycle.expiry_detail["code"].as_string() == "disabled_host"))))).all()
    problems: dict[str, dict] = {}
    for row, description in rows:
        detail = row.expiry_detail or {}
        code = detail.get("code") if isinstance(detail, dict) else None
        if row.expiry_state == "skipped" and code in TRANSIENT_REASONS and now - (row.expiry_since or row.expires_at or now) < TRANSIENT_ALERT_AFTER:
            continue
        hosts = [str(h)[:80] for h in (detail.get("hosts") or [])[:8]] if isinstance(detail, dict) and isinstance(detail.get("hosts"), list) else []
        problems[str(row.rule_id)] = {
            "rule_id": str(row.rule_id), "name": _plain(description), "state": row.expiry_state, "reason": code, "hosts": hosts or None,
            "expires_at": row.expires_at.isoformat(timespec="seconds") if row.expires_at else None, "attempts": row.expiry_attempts or None,
            "gave_up": True if isinstance(detail, dict) and detail.get("gave_up") else None, "owner": _plain(row.owner, 60)}
    return problems


# ── Batch changes (1.44 Phase 2, P2-06) ─────────────────────────────────────────────────────────────────────────────────────────
NETWORK_BATCH_WINDOW = timedelta(days=3)


async def check_network_batch_problems(db: AsyncSession) -> dict[str, dict]:
    """One problem per batch change of the last three days that did NOT end cleanly: written but not provably applied (``apply_uncertain``), taken
    back only in part (``partial``: what is left sits in the firewall's configuration and goes live with the next apply of that service, by anyone),
    or never ended (``interrupted``, also found here before anybody ran another batch: a ``started`` row older than twice the budget). Event style:
    it closes by itself after the window, with no "resolved" message. Key: the batch id. Context: no field values, only where and what."""
    from app.models.audit import AuditEvent
    from app.services import network_batch_service as batches
    now = datetime.now(timezone.utc)
    events = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "network_batch", AuditEvent.created_at >= now - NETWORK_BATCH_WINDOW)
                               .order_by(AuditEvent.created_at))).all()
    started: dict[str, AuditEvent] = {}
    ended: dict[str, AuditEvent] = {}
    for event in events:
        if event.status == "started":
            started[event.entity_id] = event
        elif event.status in batches.TERMINAL:
            ended[event.entity_id] = event
    problems: dict[str, dict] = {}
    for batch_id in {*started, *ended}:
        end, begin = ended.get(batch_id), started.get(batch_id)
        if end is not None and end.status in batches.BAD_ENDS:
            reason, row = end.status, end
        elif end is None and begin is not None and (now - begin.created_at).total_seconds() > batches.INTERRUPTED_AFTER:
            reason, row = "interrupted", begin
        else:
            continue
        details = row.details or {}
        problems[batch_id] = {"host_id": row.host_id, "host_name": row.host_name, "batch_id": batch_id, "reason": reason,
                              "backup_id": details.get("backup_id") or ((begin.details or {}).get("backup_id") if begin is not None else None)}
    return problems



# ── A tunable damaged the API of a firewall and could not be taken back (1.47 B-5) ─────────────────────────────────────────────────
SETTING_API_WINDOW = timedelta(days=14)
_SETTING_API_HINT = ("Die API der Firewall antwortet nach einer Tunable-Änderung nicht mehr richtig und OPNexus konnte sie nicht zurücknehmen. "
                     "An der Konsole: System ▸ Einstellungen ▸ Tunables, die Zeile des Tunables löschen (oder den alten Wert eintragen) und anwenden, oder "
                     "'sysctl <Name>=<alter Wert>' ausführen. Die Sicherung vor der Änderung steht in OPNexus.")


async def check_setting_api_damaged(db: AsyncSession) -> dict[str, dict]:
    """One problem per tunable change of the last 14 days whose automatic way back failed (``revert_failed`` in the change history, tunable_health). It stays open until
    a LATER change of the same firewall went through (the API answers again), so a firewall that is fixed at the console and then used is closed by itself.
    Key: the id of the history entry. Context: where and what, never a value of the firewall."""
    from app.models.audit import AuditEvent
    now = datetime.now(timezone.utc)
    failed = (await db.scalars(select(AuditEvent).where(
        AuditEvent.kind == "network", AuditEvent.status == "revert_failed", AuditEvent.action.like("tunable.%"),
        AuditEvent.created_at >= now - SETTING_API_WINDOW).order_by(AuditEvent.created_at))).all()
    problems: dict[str, dict] = {}
    for event in failed:
        later = await db.scalar(select(AuditEvent.id).where(
            AuditEvent.kind == "network", AuditEvent.host_id == event.host_id, AuditEvent.created_at > event.created_at,
            AuditEvent.status.in_(("applied", "unverified", "reverted_unhealthy"))).limit(1))
        if later is not None:
            continue
        details = event.details or {}
        name = (details.get("after") or {}).get("tunable") or (details.get("before") or {}).get("tunable") or event.entity_name      # the history's entity name is the description when there is one
        problems[str(event.id)] = {"host_id": event.host_id, "host_name": event.host_name, "tunable": name, "backup_id": details.get("backup_id"),
                                   "hinweis": _SETTING_API_HINT}
    return problems


# ── DHCP pool full (1.44 Phase 2, P2-08) ────────────────────────────────────────────────────────────────────────────────────────────
DHCP_POOL_WINDOW = timedelta(hours=6)      # how far back the samples are looked at (a firewall that is silent for longer no longer holds an alarm open)
DHCP_POOL_FRESH = timedelta(minutes=20)    # a pool with a sample this young is "current" (the sampler runs every five minutes)
_DHCP_POOL_HINT = ("Der Adressbereich ist fast voll: neue Geräte bekommen bald keine Adresse mehr. "
                   "Den Bereich vergrößern, einen weiteren anlegen oder die alten Leases prüfen.")


async def check_dhcp_pool_exhausted(db: AsyncSession) -> dict[str, dict]:
    """A DHCP pool is full: the last TWO samples of the name sampler are at or above the threshold (Settings › Operation, default 90 %). The problem
    closes only when the newest sample is five points below the threshold (hysteresis). Key: firewall and pool. Only numbers are in the context.
    While the sampler is switched off there is nothing to judge and every problem closes. A firewall that has stopped answering (no current sample of
    any pool) keeps an open problem for up to six hours; a pool that disappeared from a firewall that still answers closes it."""
    from app import runtime_settings
    from app.models.notification import NotificationProblem
    from app.services import naming_sampler
    problems = Problems()
    if not runtime_settings.value("naming_sampler_enabled"):
        return problems
    threshold = int(runtime_settings.value("dhcp_pool_alarm_percent"))
    now = datetime.now(timezone.utc)
    hosts = {host.id: host for host in await _enabled_hosts(db)}
    samples = await naming_sampler.recent_pool_samples(db, now - DHCP_POOL_WINDOW)          # newest first
    open_keys = set((await db.scalars(select(NotificationProblem.dedup_key).where(
        NotificationProblem.problem_type == "dhcp_pool_exhausted", NotificationProblem.status == "open"))).all())
    by_pool: dict[tuple, list] = defaultdict(list)
    for row in samples:
        by_pool[(row.host_id, row.key)].append(row)
    answering = {host_id for (host_id, _), rows in by_pool.items() if now - rows[0].sampled_at <= DHCP_POOL_FRESH}
    for (host_id, key), rows in by_pool.items():
        host = hosts.get(host_id)
        dedup = f"{host_id}:{key}|"          # ends with a mark: the cycle matches the preserved keys by prefix, and one pool key can be the start of another
        if host is None:
            continue
        was_open = dedup in open_keys
        if now - rows[0].sampled_at > DHCP_POOL_FRESH:
            if was_open and host_id not in answering:
                problems.preserve_prefixes.add(dedup)       # the firewall is silent: leave the alarm as it is
            continue
        verdict = naming_sampler.pool_verdict(rows, threshold, was_open)
        if verdict is None and was_open:
            problems.preserve_prefixes.add(dedup)           # the newest sample was not counted: neither open nor close
        if verdict:
            row = rows[0]
            problems[dedup] = {
                "host_id": str(host_id), "host_name": host.name, "service": key.split(":", 1)[0], "pool": key, "used": row.used, "size": row.size,
                "used_percent": round(row.used * 100 / row.size, 1) if row.size else None, "schwelle_prozent": threshold, "hinweis": _DHCP_POOL_HINT,
            }
    return problems


# ── Kea HA: partner not reachable (1.45 K4) ──────────────────────────────────────────────────────────────────────────────────────────
_KEA_HA_HINT = ("Das Kea-HA-Paar arbeitet ohne Partner: fällt auch diese Firewall aus, gibt es kein DHCP mehr. "
                "Den Partner und die Verbindung zwischen den beiden Kea-Diensten prüfen (Peer-Adresse und -Port).")


async def check_kea_ha_partner(db: AsyncSession) -> dict[str, dict]:
    """A firewall of a Kea HA pair has been cut off from its partner for at least `kea_ha_alarm_minutes` (setting, default 5), by the unbroken run of failed
    contacts in ITS OWN Kea log (`kea_ha_state_service`: no clock of this server, no skew). One problem per firewall. Only firewalls of a cluster with HA
    switched on and Kea running are looked at. The problem closes when the log shows the partner again (a change with a known partner state), HA is switched
    off or Kea stops. What cannot be judged (settings or log unreadable, no right to read the Kea log) leaves an open problem as it is. The context holds
    node names, a state word and times, never a log line or a client."""
    from app import runtime_settings
    from app.services import kea_ha_service, kea_ha_state_service
    problems = Problems()
    if not runtime_settings.value("kea_ha_alarm_enabled"):
        return problems
    limit = int(runtime_settings.value("kea_ha_alarm_minutes")) * 60
    for host in await _enabled_hosts(db):
        if not host.cluster_name:
            continue
        key = f"{host.id}|"          # ends with a mark: the cycle matches preserved keys by prefix
        read = await kea_ha_service.read_cached(host)
        if read.status == "unavailable":
            problems.preserve_prefixes.add(key)
            continue
        if read.status != "ok" or read.ha is None or not read.ha.enabled:
            continue
        state = await kea_ha_state_service.observe(host, read.ha)
        if state.status in ("unavailable", "forbidden"):
            problems.preserve_prefixes.add(key)
            continue
        if state.partner_interrupted and (state.interrupted_seconds or 0) >= limit:
            problems[key] = {
                "host_id": str(host.id), "host_name": host.name, "cluster_name": host.cluster_name, "zustand": state.state,
                "seit": f"{state.interrupted_since} (Firewall-Zeit)", "dauer_min": (state.interrupted_seconds or 0) // 60,
                "schwelle_min": limit // 60, "hinweis": _KEA_HA_HINT,
            }
    return problems


# ── Configuration baseline (1.47, A-4) ───────────────────────────────────────────────────────────────────────────────────────────

async def check_baseline_drift(db: AsyncSession) -> dict[str, dict]:
    """One problem per firewall and deviation state: the key is ``<host id>|g<generation>`` (``baseline_drift_service`` raises the generation only when a
    deviation shows up that the previous state did not have, so the same deviation is reported once, not every night, and a new one is reported again). The
    areas that count are those at or above the alarm level (setting, default medium) that were not received from the HA partner by sync. A baseline file that
    is missing or changed is a deviation of its own (level high). While a firewall cannot be judged (backup unreadable or too old, firewall switched off in
    OPNexus) an open alarm stays as it is. The context holds levels, counts and generalised paths, never a value, a name or a path with a key."""
    from app.models.config_baseline import ConfigBaseline
    from app.services import baseline_drift_service as bd
    problems = Problems()
    hosts = {h.id: h for h in (await db.scalars(select(OpnsenseHost))).all()}
    states = await bd.list_states(db)
    threshold = bd.alarm_threshold()
    active = {b.id: b for b in (await db.scalars(select(ConfigBaseline).where(ConfigBaseline.active.is_(True)))).all()}
    for host_id, row in states.items():
        host = hosts.get(host_id)
        if host is None:
            continue
        if not host.enabled or row.state in bd.KEEPS_ALARM:
            problems.preserve_prefixes.add(f"{host_id}|")          # nothing can be judged now: neither open nor close
            continue
        if row.state == bd.INTEGRITY:
            sections, code = [], "baseline_integrity"
        elif row.state == bd.DRIFT:
            sections, code = bd.counting(row, threshold), "drift"
            if not sections:
                continue
        else:
            continue
        baseline = active.get(row.baseline_id)
        partner = (row.ha or {}).get("partner")
        equal = [s for s in sections if s.get("partner_equal")]
        problems[f"{host_id}|g{row.generation}"] = {
            "host_id": str(host_id), "host_name": host.name, "code": code,
            "severity": "high" if code == "baseline_integrity" else max((s["severity"] for s in sections), key=_level_rank),
            "reason": row.code if code == "baseline_integrity" else None,
            "sections": [{k: s.get(k) for k in ("area", "severity", "changed", "added", "removed", "reordered", "rekeyed", "truncated", "paths")} for s in sections],
            "synced_to": partner if partner and equal and row.sync_source else None,
            "same_on": partner if partner and equal and not row.sync_source else None,
            "baseline_id": str(row.baseline_id) if row.baseline_id else None,
            "baseline_approved_at": baseline.approved_at.isoformat(timespec="seconds") if baseline is not None else None,
            "baseline_approved_by": baseline.approved_by if baseline is not None else None,
            "compared_at": row.compared_at.isoformat(timespec="seconds") if row.compared_at else None,
            "generation": row.generation,
        }
    return problems


def _level_rank(level: str) -> int:
    from app.services import baseline_severity
    return baseline_severity.rank(level)


async def annotate_baseline_outcomes(db: AsyncSession, resolved, opened) -> list:
    """The ``baseline_drift`` problems that just closed: each gets the reason (``fixed``, ``rebaselined``, ``baseline_ended``, ``host_removed``) that the
    "resolved" message names. A problem that was only replaced by a NEWER state of the same firewall (one just opened for it) is not "fixed": it is dropped from
    the returned list, so no "resolved" message goes out for it (the new message tells the story). Returns what is still to be announced as resolved."""
    from app.services import baseline_drift_service as bd
    now_open = {p.context.get("host_id") for p in opened if p.context}
    kept = []
    for problem in resolved:
        context = problem.context or {}
        if context.get("host_id") in now_open:
            problem.resolved_notified_at = datetime.now(timezone.utc)
            continue
        try:
            host_id = uuid.UUID(str(context.get("host_id")))
        except ValueError:
            host_id = None
        reason = await bd.resolution_of(db, host_id, context.get("baseline_id"))
        problem.context = {**context, "resolution": reason}
        kept.append(problem)
    return kept


# ── Scheduled reports (1.47, A-8) ────────────────────────────────────────────────────────────────────────────────────────────────

async def check_report_not_sent(db: AsyncSession) -> dict[str, dict]:
    """One problem per schedule whose last send did not happen (skipped: the planning account lost a right or the target is gone; failed: the mail could not
    be sent). It closes by itself when a later send succeeds, when the schedule is switched off or deleted; it is an event, so no "resolved" message goes out
    (notification_service._NO_RESOLVED_NOTICE). The context holds the name, the kind and a reason code, never a recipient or a row of the report."""
    from app.services import report_schedule_service
    problems: dict[str, dict] = {}
    for sched in await report_schedule_service.problems(db):
        problems[str(sched.id)] = {
            "schedule_id": str(sched.id), "name": sched.name, "report_kind": sched.kind, "status": sched.last_status,
            "reason": (sched.last_detail or {}).get("reason"), "at": sched.last_run_at.isoformat(timespec="seconds") if sched.last_run_at else None,
        }
    return problems
