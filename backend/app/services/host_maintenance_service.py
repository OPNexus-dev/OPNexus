"""Single-host maintenance. Previews are short-lived, bound to state and single use.
An accepted request is NOT proof of completed reboot/update. Explicit human
verification closes the operation; uncertain transport results are never retried.
"""
import asyncio
import hashlib
import json
from datetime import datetime, timezone
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import side_engine
from app.errors import ErrorCode, api_error
from app.models import OpnsenseHost, RuleDeployment, AliasDeployment, PortForwardDeployment, OneToOneDeployment, OutboundNatDeployment, NptDeployment, CategoryDeployment
from app.models.fw_account import FwAccountDeployment, FwGroupDeployment
from app.models.host_operation import HostOperation
from app.models.ids_profile import IdsProfileDeployment
from app.models.restore_operation import RestoreOperation
from app.services import opnsense_client as client, backup_store, carp_maintenance_window_service, firmware_read_cache
from app.services.opnsense_client import OpnsenseAPIError
from app.services.deploy_flow import HELD_BLOCKS_RELOAD, HELD_PREFIX, releasing_held, unsettled
from app.services.host_status_service import get_statuses

DEPLOYMENTS = (RuleDeployment, AliasDeployment, PortForwardDeployment, OneToOneDeployment, OutboundNatDeployment, NptDeployment, CategoryDeployment, IdsProfileDeployment, FwGroupDeployment, FwAccountDeployment)
ACTIVE = ("starting", "submitted", "unknown")
CARP_MIN_WAIT = 5                                          # seconds: a CARP switch is confirmed (by hand or by itself) no sooner than this after it started
SUPERSEDABLE = ("submitted", "unknown")                    # a handover whose toggle has been answered; ``starting`` is a toggle still in flight (RV2-4)


def normalized_version(value) -> str:
    """The installed version as one comparable text: trimmed, the first word only (a status may append a note), no case difference. "" when there is none."""
    parts = str(value).split() if value is not None else []
    return parts[0].lower() if parts else ""


def supersedable_handover(op, host_id, now: datetime | None = None) -> bool:
    """May "Restore CARP normal operation" of this firewall close this operation as superseded? Only a handover (``carp_enter``) whose toggle was answered
    (``submitted``/``unknown``) and that started at least ``CARP_MIN_WAIT`` seconds ago. One that is ``starting`` has its toggle in flight: the firewall may
    apply the flag any moment, so a restore that read the flag now must not cancel it (RV2-4)."""
    if op.host_id != host_id or op.action != "carp_enter" or op.status not in SUPERSEDABLE:
        return False
    if op.started_at is None:
        return True
    return ((now or datetime.now(timezone.utc)) - op.started_at).total_seconds() >= CARP_MIN_WAIT
INFO_STATE_TIMEOUT = 5.0      # seconds the card of the firewall waits for the package list (`firmware/info`); the status has the version too
# A restore that's been handed off to a human (manually applying it via the
# OPNsense GUI) is exactly the window where an automated push or reboot/
# update could land mid-restore or on stale config — block both until the
# operator confirms or cancels it. "preview" alone blocks nothing since
# nothing has actually happened yet.
RESTORE_OPEN = ("handed_off",)


# What an open operation is called in messages (also used by the dashboard).
OPERATION_LABELS = {
    "reboot": "Neustart",
    "update": "Firmware-Update",
    "major_update": "Major-Upgrade",
    "firmware_rollback": "Firmware-Rückweg",
    "carp_enter": "CARP-Übergabe",
    "carp_leave": "CARP-Normalbetrieb",
    "plugin_install": "Plugin-Installation",
    "plugin_remove": "Plugin-Entfernung",
    "plugin_lock": "Plugin-Sperre",
    "plugin_unlock": "Plugin-Freigabe",
}
# Keys of a state that are advice for the reader and not part of what a preview binds: they may change between the preview and
# the execute (a cached DHCP read that expires) and must not make the preview "changed" (1.45, H4).
NOTICE_KEYS = ("notices",)


def fingerprint(data):
    if isinstance(data, dict):
        data = {k: v for k, v in data.items() if k not in NOTICE_KEYS}
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()


async def peers(db, host):
    if host.cluster_name:
        return list((await db.scalars(select(OpnsenseHost).where(OpnsenseHost.cluster_name == host.cluster_name).order_by(OpnsenseHost.id))).all())
    return [host]


async def ensure_no_open_cleanup(db, hosts):
    """A rule cleanup (1.31) that is running, waiting for its confirmation or unresolved owns the host and its
    cluster peers: nothing else may write to the firewall until it is confirmed, reverted or settled."""
    from app.services.rule_cleanup_service import has_open_cleanup
    ids = set()
    for host in hosts:
        ids.update(h.id for h in await peers(db, host))
    if ids and await has_open_cleanup(db, ids):
        raise api_error(409, ErrorCode.OPEN_CLEANUP_BLOCKS_DEPLOY)


async def ensure_no_open_cleanup_on(db, model, condition):
    """ensure_no_open_cleanup for every host that has a deployment row of ``model`` matching ``condition`` (the
    undeploy paths: deleting a central object removes it from all its firewalls)."""
    ids = set((await db.scalars(select(model.host_id).where(condition))).all())
    hosts = [h for h in [await db.get(OpnsenseHost, i) for i in ids] if h is not None]
    await ensure_no_open_cleanup(db, hosts)
    await ensure_nothing_held_back(db, hosts)


async def ensure_nothing_held_back(db, hosts):
    """1.48 review E2: a refused change that could not be taken out of a firewall's configuration would go live with the next apply of
    anybody. Until its rollback went through, nothing else is applied there (the rollback itself does not ask this)."""
    ids = set()
    for host in hosts:
        ids.update(h.id for h in await peers(db, host))
    if not ids:
        return
    held = await db.scalar(select(OpnsenseHost.name).join(RuleDeployment, RuleDeployment.host_id == OpnsenseHost.id).where(
        RuleDeployment.host_id.in_(ids), RuleDeployment.status.in_(("error", "revert_failed")), RuleDeployment.message.startswith(HELD_PREFIX)).limit(1))
    if held:
        raise api_error(409, ErrorCode.FIREWALL_HOLDS_UNAPPLIED_CHANGE, host=held)


def _held_rows(*columns):
    return select(*columns).where(RuleDeployment.status.in_(("error", "revert_failed")), RuleDeployment.message.startswith(HELD_PREFIX))


async def held_host_ids(db) -> set:
    """The firewalls with a held-back change. The revert sweeps of the other kinds leave theirs due: they end with a reload of the filter."""
    return set((await db.scalars(_held_rows(RuleDeployment.host_id))).all())


async def without_held(db, deployments: list) -> list:
    held = await held_host_ids(db) if deployments else set()
    return [d for d in deployments if d.host_id not in held]


async def ensure_reload_allowed(host):
    """Backstop for everything that does not ask ``ensure_nothing_held_back`` first (a retry of another kind's rollback, say): every
    request that reloads the packet filter (also an alias reconfigure, seen live on 26.7) comes through here. Its own connection: the
    caller may be a worker without a database session, or hold the write lock."""
    async with AsyncSession(side_engine) as db:
        held = set((await db.scalars(_held_rows(RuleDeployment.id).where(RuleDeployment.host_id == host.id))).all())
    if held - releasing_held.get():
        raise OpnsenseAPIError(HELD_BLOCKS_RELOAD)


async def ensure_no_maintenance(db, hosts, *, cleanup=True):
    """cleanup=False: only the cleanup service itself, which reports an open cleanup with its own error code."""
    ids = set()
    for host in hosts:
        ids.update(h.id for h in await peers(db, host))
    if ids and await db.scalar(select(HostOperation.id).where(HostOperation.host_id.in_(ids), HostOperation.status.in_(ACTIVE)).limit(1)):
        raise api_error(409, ErrorCode.OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY)
    if ids and await db.scalar(select(RestoreOperation.id).where(RestoreOperation.host_id.in_(ids), RestoreOperation.status.in_(RESTORE_OPEN)).limit(1)):
        raise api_error(409, ErrorCode.OPEN_RESTORE_BLOCKS_DEPLOY)
    await ensure_nothing_held_back(db, hosts)
    if cleanup and ids:
        await ensure_no_open_cleanup(db, hosts)
        # An unconfirmed (or failed-to-revert) change of the rule ORDER: a deploy now would build on a position that may be
        # taken back, and its own positioning would fight the revert.
        from app.services.rule_order_service import has_open_change
        if await has_open_change(db, ids):
            raise api_error(409, ErrorCode.OPEN_ORDER_CHANGE_BLOCKS_DEPLOY)


async def _shared_change_blockers(db, fleet, ignore_operation=None):
    """`ignore_operation(op)` -> True leaves an open maintenance operation out of the blocker (1.47: "Restore CARP normal operation" supersedes the open, not effective handover of the same firewall)."""
    blocked = []
    fleet_ids = [h.id for h in fleet]
    for model in DEPLOYMENTS:
        if await db.scalar(select(model.id).where(model.host_id.in_(fleet_ids), unsettled(model)).limit(1)):
            blocked.append("Offene Bestätigung oder fehlgeschlagener Rollback im Host/Cluster.")
            break
    operations = list((await db.scalars(select(HostOperation).where(HostOperation.host_id.in_(fleet_ids), HostOperation.status.in_(ACTIVE))
                                        .order_by(HostOperation.created_at, HostOperation.id))).all())
    if ignore_operation is not None:
        operations = [op for op in operations if not ignore_operation(op)]
    if operations:
        # Names the action and the host. The frontend (lib/maintenanceNotices.ts, pendingOperations) reads this text apart again: change both together.
        named = "; ".join(f"{OPERATION_LABELS.get(op.action, op.action)} auf {op.host_name}" for op in operations)
        blocked.append(f"Eine frühere Wartungsaktion ({named}) im Host/Cluster muss zuerst geprüft und abgeschlossen werden.")
    if await db.scalar(select(RestoreOperation.id).where(RestoreOperation.host_id.in_(fleet_ids), RestoreOperation.status.in_(RESTORE_OPEN)).limit(1)):
        blocked.append("Eine Wiederherstellung im Host/Cluster ist offen und muss zuerst bestätigt oder abgebrochen werden.")
    from app.services.rule_cleanup_service import has_open_cleanup
    if await has_open_cleanup(db, fleet_ids):
        blocked.append("Eine Regel-Bereinigung im Host/Cluster ist offen und muss zuerst bestätigt oder zurückgenommen werden.")
    return blocked


def _serving(state) -> bool:
    return any(svc.enabled is True and svc.running is True for svc in (state.dnsmasq, state.kea, state.isc))


def _serving_names(state) -> list[str]:
    return [name for name, svc in (("dnsmasq", state.dnsmasq), ("kea", state.kea), ("isc", state.isc)) if svc.enabled is True and svc.running is True]


def _maybe_serving(state) -> bool:
    """A service of the partner that may hand out leases: running, and not known to be switched off."""
    return any(svc.running is True and svc.enabled is not False for svc in (state.dnsmasq, state.kea, state.isc))


async def dhcp_notices(db, host, fleet) -> list[dict]:
    """Advice (never a blocker): this firewall serves DHCP and a cluster partner does not, so DHCP is down while this one restarts
    or is switched to maintenance. Reads the cached DHCP detection (dhcp_service.detect, not fresh); anything unreadable leaves the
    notice out, a failure here never changes the state or blocks anything."""
    others = [h for h in fleet if h.id != host.id]
    if not host.cluster_name or not others:
        return []
    try:
        from app.services import dhcp_service
        mine = await dhcp_service.detect(host)
        served = _serving_names(mine)
        if not served:
            return []
        bare = []
        for other in others:
            theirs = await dhcp_service.detect(other)
            # An unreadable service list says nothing about the partner: no claim then.
            if "services" in theirs.unavailable or _maybe_serving(theirs):
                continue
            bare.append(other.name)
        if not bare:
            return []
        return [{"code": "partner_without_dhcp", "params": {"service": ", ".join(served), "partners": ", ".join(sorted(bare))}}]
    except Exception:  # noqa: BLE001 - advice only
        return []


async def inspect_host(db, host, *, skip_role_checks=False, cached_reads=False):
    """skip_role_checks: for the planned CARP handover, where the node is still MASTER when
    it is inspected and becomes BACKUP only afterwards (the role is verified separately).
    cached_reads: only for the pages that LOOK (the Update Center status): the package list and the status come from `firmware_read_cache` (one read at a time, not
    again at once after a slow one, last known values instead), because on a firewall without internet each of these reads starts a hanging package query (RV21a B1).
    Everything that decides about an action reads the firewall itself."""
    fleet = await peers(db, host)
    # `firmware/info` (the whole package list, hundreds of KB) is the slowest read and only gives the installed version, which the (cached, small) `firmware/status` carries as
    # well. A firewall whose package repository is broken answers it very late or not at all (seen live: 10 s timeout, the whole card failed with an empty reason): then the
    # version comes from the status, and only when that does not have it either, the update actions are blocked. Every other read stays fail closed.
    stale_read = None
    if cached_reads:
        statuses, running = await asyncio.gather(get_statuses(fleet), client.get_firmware_running(host), return_exceptions=True)
        for reading in (statuses, running):
            if isinstance(reading, BaseException): raise reading
        got = await firmware_read_cache.read(host.id, lambda: client.get_firmware_info(host, read_timeout=INFO_STATE_TIMEOUT), lambda: client.get_firmware_status(host), running.get("status"))
        firmware, info = got["firmware"], got["info"]
        stale_read = got["read_at"] if got["stale"] else None
    else:
        statuses, info, firmware, running = await asyncio.gather(
            get_statuses(fleet), client.get_firmware_info(host, read_timeout=INFO_STATE_TIMEOUT), client.get_firmware_status(host), client.get_firmware_running(host), return_exceptions=True)
        for reading in (statuses, firmware, running):
            if isinstance(reading, BaseException): raise reading
        if isinstance(info, BaseException):
            if not isinstance(info, client.OpnsenseAPIError): raise info
            info = {}
    # The package list is the authority; the cached status only stands in when it did not answer (it can still show the version from before an update). Either
    # way the value is normalised, so the preview fingerprint does not depend on which of the two answered (RV2).
    version = normalized_version(info.get("product_version")) or normalized_version(firmware.get("product_version")) or None
    blocked = []
    if not host.enabled: blocked.append("Host ist deaktiviert.")
    if statuses.get(host.id, {}).get("status") != "online": blocked.append("Host ist nicht erreichbar.")
    # Fail closed: only the verified ready value permits a disruptive action.
    if running.get("status") != "ready": blocked.append("Firmware-Auftrag läuft oder Status ist unbekannt.")
    if host.cluster_name and not skip_role_checks:
        others = [h for h in fleet if h.id != host.id]
        if statuses.get(host.id, {}).get("carp_status") != "BACKUP":
            blocked.append("Cluster-Wartung nur auf dem CARP-BACKUP. Rollenwechsel separat in OPNsense durchführen.")
        if not others or not all(h.enabled and statuses.get(h.id, {}).get("status") == "online" for h in others) or not any(statuses.get(h.id, {}).get("carp_status") == "MASTER" for h in others):
            blocked.append("Kein erreichbarer aktiver Cluster-Partner bestätigt.")
    blocked.extend(await _shared_change_blockers(db, fleet))
    backups = backup_store.list_snapshots(host.id)
    latest = backups[0] if backups else None
    fresh = bool(latest and latest['size'] > 0 and (datetime.now(timezone.utc)-latest['created_at']).total_seconds() <= 86400)
    snapshot = {
        "host_id": str(host.id), "host_name": host.name, "base_url": host.base_url, "enabled": host.enabled,
        "verify_tls": host.verify_tls, "cluster_name": host.cluster_name,
        "carp_status": statuses.get(host.id, {}).get("carp_status"),
        "carp_maintenance_mode": statuses.get(host.id, {}).get("carp_maintenance_mode", False),
        "version": version,  # None = not readable; the page writes the word in its own language
        "running": running.get("status", "unknown"),
        "firmware_status": firmware.get("status", "unknown"), "firmware_message": firmware.get("status_msg", ""),
        "last_check": firmware.get("last_check"), "reboot_required": str(firmware.get("status_reboot", "0")) == "1",
        "packages": firmware.get("all_packages", {}), "upgrade_sets": firmware.get("all_sets", {}), "product_latest": firmware.get("product_latest"),
        "peers": [{"id": str(h.id), "name": h.name, "enabled": h.enabled,
                   "status": statuses.get(h.id, {}).get("status"), "carp_status": statuses.get(h.id, {}).get("carp_status"),
                   "carp_maintenance_mode": statuses.get(h.id, {}).get("carp_maintenance_mode", False)} for h in fleet],
        "backup": {"id": latest['id'], "created_at": latest['created_at'].isoformat(), "size": latest['size']} if latest else None,
        "backup_fresh": fresh, "blocked": blocked,
        "notices": await dhcp_notices(db, host, fleet),
    }
    if cached_reads:
        snapshot["firmware_read_at"] = stale_read     # set: the version, the last check and the package list are the last known ones (the firewall answered slowly or not at all)
    backup_blocker = [] if fresh else ["Vor der Installation ein lokales Konfigurationsbackup erstellen (maximal 24 Stunden alt)."]
    # Without the installed version nobody can check after the update that it arrived: no update, no major upgrade (a reboot does not depend on it).
    version_blocker = [] if version else ["Die installierte Version konnte nicht gelesen werden (die Paketliste der Firewall antwortet nicht). Updates sind gesperrt, bis sie lesbar ist."]
    snapshot['actions'] = {
        "reboot": blocked,
        "update": blocked + backup_blocker + version_blocker
                          + ([] if firmware.get("status") == "update" else ["Kein stabiles Update zur Installation gemeldet. Update-Suche ausführen."]),
        # Major upgrades reuse every gate the stable update path has (backup
        # freshness, HA ordering, no open deploy/restore) plus the same
        # fail-closed `running == "ready"` check at preview/execute time in
        # maintenance.py - OPNsense's own statusAction() only ever reports
        # "upgrade" once there are zero pending "update" packages, so this
        # can never race ahead of a pending stable update.
        "major_update": blocked + backup_blocker + version_blocker
                          + ([] if firmware.get("status") == "upgrade" else ["Kein Major-Upgrade zur Installation gemeldet. Update-Suche ausführen."]),
    }
    return snapshot


async def _firmware_busy_blockers(db, fleet, running) -> list[str]:
    """One sentence per cluster node that is not "ready" for the CARP switch, saying WHICH node and WHAT it is busy with (RV19 F-U2): an update check that OPNexus
    started (wait and try again), an update or upgrade (wait until it is over), or a state that cannot be read. An update check that OPNexus started and that
    has been busy for more than 10 minutes is hung (a firewall without internet access): it does not hold the switch back, a real job always does."""
    from app.services import firmware_check_registry as registry
    texts = []
    for node, answer in zip(fleet, running):
        state = answer.get("status") if isinstance(answer, dict) else None
        if state == "ready":
            continue
        if state != "busy":
            texts.append(f"Der Firmware-Zustand von {node.name} ist unbekannt; gleich noch einmal versuchen.")
            continue
        kind = registry.classify_busy(node.id, await registry.has_real_job(db, node.id))
        if kind == "check":
            texts.append(f"Auf {node.name} läuft gerade eine Update-Suche; kurz warten und dann erneut versuchen.")
        elif kind == "job":
            texts.append(f"Auf {node.name} läuft ein Firmware-Auftrag; warten, bis er beendet ist, und dann erneut versuchen.")
    return texts


def _is_master_without_demotion(current: dict) -> bool:
    """This firewall reports MASTER with a demotion counter of exactly 0 (it carries the traffic at full priority); an unreadable counter does not count."""
    if current.get("carp_status") != "MASTER":
        return False
    try:
        return int(str(current.get("carp_demotion")).strip()) == 0
    except (TypeError, ValueError):
        return False


async def inspect_carp_switch(db, host):
    """Return a fail-closed snapshot for the upstream CARP-mode toggle."""
    fleet = await peers(db, host)
    statuses = await get_statuses(fleet)
    blocked = []
    if not host.enabled:
        blocked.append("Host ist deaktiviert.")
    if not host.cluster_name or len(fleet) < 2:
        blocked.append("CARP-Rollenwechsel benötigt einen Cluster mit mindestens zwei Hosts.")
    current = statuses.get(host.id, {})
    if current.get("status") != "online":
        blocked.append("Der ausgewählte Host ist nicht erreichbar.")
    if not current.get("carp_allowed", False):
        blocked.append("CARP ist auf dem ausgewählten Host deaktiviert.")
    maintenance_mode = bool(current.get("carp_maintenance_mode"))
    action = "carp_leave" if maintenance_mode else "carp_enter"
    others = [h for h in fleet if h.id != host.id]
    if action == "carp_enter":
        if current.get("carp_status") != "MASTER":
            blocked.append("Nur der aktuelle CARP-MASTER kann auf den Partner umgeschaltet werden.")
        if not any(h.enabled and statuses.get(h.id, {}).get("status") == "online" and statuses.get(h.id, {}).get("carp_status") == "BACKUP" for h in others):
            blocked.append("Kein erreichbarer CARP-BACKUP als Übernahmeziel bestätigt.")
        already_demoted = next((h for h in others if statuses.get(h.id, {}).get("carp_maintenance_mode")), None)
        if already_demoted:
            # A demoted BACKUP still reports carp_status BACKUP, so the check
            # above alone can't catch this: demoting a second node on top of
            # an already-demoted one leaves both stuck (observed live twice —
            # OPNsense's maintenance toggle then doesn't reliably re-elect,
            # see opnsense/core#7877). The only valid way back is leaving
            # maintenance on the node that's still in it.
            blocked.append(f"{already_demoted.name} steht bereits im CARP-Wartungsmodus. Zuerst dort „CARP-Normalbetrieb herstellen“ verwenden, nicht hier erneut umschalten.")
    elif not any(h.enabled and statuses.get(h.id, {}).get("status") == "online" and statuses.get(h.id, {}).get("carp_status") == "MASTER" for h in others) \
            and not _is_master_without_demotion(current):
        # Leaving maintenance needs a MASTER that carries the traffic: a partner, or (1.47, R1-8) this firewall itself. After a handover that did not take effect the
        # firewall holds the maintenance flag with demotion 0 and is still MASTER: the flag does no harm to the traffic and must be removable here.
        blocked.append("Kein erreichbarer CARP-MASTER bestätigt, der den Verkehr aktuell trägt.")
    running = await asyncio.gather(*(client.get_firmware_running(h) for h in fleet))
    blocked.extend(await _firmware_busy_blockers(db, fleet, running))
    # The way back must not be blocked by the handover it undoes: an open "CARP handover" of this very firewall (typically one that did not take effect) is closed by the restore.
    blocked.extend(await _shared_change_blockers(db, fleet, (lambda op: supersedable_handover(op, host.id)) if action == "carp_leave" else None))
    window = await carp_maintenance_window_service.active_window(db, host.id)
    return {
        "host_id": str(host.id), "host_name": host.name, "base_url": host.base_url,
        "cluster_name": host.cluster_name, "action": action,
        "carp_status": current.get("carp_status"),
        "carp_maintenance_mode": maintenance_mode,
        "carp_demotion": current.get("carp_demotion"),
        "peers": [{"id": str(h.id), "name": h.name, "status": statuses.get(h.id, {}).get("status"),
                   "carp_status": statuses.get(h.id, {}).get("carp_status"),
                   "carp_maintenance_mode": statuses.get(h.id, {}).get("carp_maintenance_mode", False)} for h in fleet],
        "blocked": blocked, "actions": {"carp": blocked},
        "notices": await dhcp_notices(db, host, fleet) if action == "carp_enter" else [],
        "auto_revert_window": {"auto_revert_at": window.auto_revert_at.isoformat()} if window and window.auto_revert_at else None,
    }
