"""Plugin jobs (1.47, B-4 and A-14): install, remove, lock and unlock a plugin on one or many firewalls.

A job is a ``FleetJob`` (services/fleet_job_runner.py carries it out in waves); this module is what is specific to plugins:

* the DRAFT (``create_draft``: who, what, where, in which waves; changes nothing on a firewall) and the PREVIEW (``preview_spec``: per firewall the action, the
  version that would be installed, blocks, risks that must be acknowledged, warnings; reads only, mostly from the cache of the plugin inventory),
* the START and the other ways a person acts on a job (``start_job``, ``cancel_job``, ``resume`` and ``undo_draft`` live in the router and the runner),
* the CHECKS that decide whether a firewall may be written now (``host_blocks``, ``host_risks``): the same code in the preview and in every step.

The steps themselves (the stillness-proof ways around the silent failure of the OPNsense firmware API) are in ``plugin_job_steps``. This module and its
siblings know exactly four calls that write to a firewall: ``plugin_action`` with install, remove, lock or unlock. They never update, upgrade or restart
(tests/test_no_upgrade_or_reboot_path.py reads the source to make sure of that).
"""
from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.acme_account import AcmeAccount
from app.models.acme_certificate_request import AcmeCertificateRequest
from app.models.fleet_job import FleetJob, FleetJobItem
from app.models.host import OpnsenseHost
from app.models.rollout import RolloutRun, RolloutRunHost
from app.services import fleet_job_runner as runner
from app.services import opnsense_client as client
from app.services import plugin_inventory_service as inventory
from app.services import rollout_engine
from app.services.approval_fingerprints import digest
from app.services.host_maintenance_service import ensure_no_maintenance, peers
from app.services.host_status_service import get_statuses
from app.services.network_kinds_core import risk
from app.services.opnsense_client import OpnsenseAPIError

logger = logging.getLogger(__name__)

KIND_ACTION = {"plugin_install": "install", "plugin_remove": "remove", "plugin_lock": "lock", "plugin_unlock": "unlock"}
ACTION_KIND = {v: k for k, v in KIND_ACTION.items()}
INVERSE_ACTION = {"install": "remove", "remove": "install", "lock": "unlock", "unlock": "lock"}
HOST_OPERATION = {"install": "plugin_install", "remove": "plugin_remove", "lock": "plugin_lock", "unlock": "plugin_unlock"}     # HostOperation.action (20 characters at most)

# Plugins OPNexus itself needs on a firewall and therefore never removes from here. Empty for now: the name of the Guarded Change agent package is not fixed yet.
PROTECTED_PLUGINS: frozenset[str] = frozenset()
# `os-acme-client` is what OPNexus' own ACME accounts and certificates live in on the firewall.
ACME_PLUGIN = "os-acme-client"

BUSY_PATIENCE = timedelta(minutes=10)          # a firmware job that is running on the firewall: wait this long before the step is blocked
STATUS_STALE = timedelta(hours=24)
MAX_PLUGIN_HOSTS = runner.MAX_HOSTS

# Plugin tier of the OPNsense catalogue: "3" = community (live: 96 of 108 on 26.7.10; the meaning of 1 and 2 UNCHECKED)
COMMUNITY_TIER = "3"


# ── facts about one firewall ───────────────────────────────────────────────────────────────────────────────────

@dataclass
class Facts:
    host: OpnsenseHost
    read_status: str = "unknown"                 # ok | forbidden | unavailable | unknown (nothing read)
    reason: str | None = None
    installed: bool = False
    locked: bool = False
    version: str = ""
    catalogue: inventory.CatalogueEntry | None = None
    product_version: str = ""
    online: str = "unknown"                      # online | offline | disabled (host_status_service)
    role: str | None = None                      # MASTER | BACKUP | None
    firmware: dict | None = None                 # core/firmware/status (cached result on the firewall)
    running: str | None = None                   # core/firmware/running: ready | busy | None (unknown)
    partner_installed: bool | None = None        # of the other node of a pair that is NOT a target (for "the pair will differ")
    catalogue_known: bool = True                 # the firewall listed ANY package of the remote catalogue (False: it cannot reach the mirror, so "not in the catalogue" says nothing)
    stale_since: datetime | None = None          # the plugin list is the LAST KNOWN one (the live read timed out), read at this time (1.47 B-4)


def facts_from_read(host: OpnsenseHost, plugin: str, read: inventory.Read | None) -> Facts:
    out = Facts(host=host)
    if read is None:
        return out
    out.read_status, out.reason = read.status, read.reason
    if read.status == "ok":
        entry = read.entries.get(plugin)
        out.installed, out.locked, out.version = bool(entry and entry.installed), bool(entry and entry.installed and entry.locked), entry.version if entry and entry.installed else ""
        out.catalogue, out.product_version = read.catalogue.get(plugin), read.product_version
        out.catalogue_known = bool(read.catalogue)
    return out


def facts_from_info(host: OpnsenseHost, plugin: str, info) -> Facts:
    """The facts out of a fresh `core/firmware/info` answer; read_status stays "unavailable" for an answer without a plugin list."""
    out = Facts(host=host, read_status="unavailable", reason="unusable")
    entries = inventory.parse_plugins(info)
    if entries is None:
        return out
    entry = entries.get(plugin)
    out.read_status, out.reason = "ok", None
    out.installed, out.locked, out.version = bool(entry and entry.installed), bool(entry and entry.installed and entry.locked), entry.version if entry and entry.installed else ""
    catalogue = inventory.parse_catalogue(info)
    out.catalogue, out.product_version, out.catalogue_known = catalogue.get(plugin), inventory.product_version_of(info), bool(catalogue)
    return out


def goal_reached(action: str, facts: Facts) -> bool:
    if action == "install":
        return facts.installed
    if action == "remove":
        return not facts.installed
    if action == "lock":
        return facts.installed and facts.locked
    return facts.installed and not facts.locked        # unlock


def will_change(action: str, facts: Facts) -> bool | None:
    """True/False once the firewall was read, None when nothing is known."""
    return None if facts.read_status != "ok" else not goal_reached(action, facts)


def _fw_value(firmware: dict | None, key: str) -> str:
    if not isinstance(firmware, dict):
        return ""
    value = firmware.get(key)
    if value in (None, "") and isinstance(firmware.get("product"), dict):
        value = firmware["product"].get(key)
    return str(value).strip() if value not in (None, "") else ""


def core_outdated(facts: Facts) -> bool:
    """The firewall refuses plugins while its core is behind the package repository ("Installation out of date"): status "update" and a newer product version."""
    latest, current = _fw_value(facts.firmware, "product_latest"), _fw_value(facts.firmware, "product_version") or facts.product_version
    return _fw_value(facts.firmware, "status") == "update" and bool(latest) and bool(current) and latest != current


def last_check_old(firmware: dict | None, now: datetime | None = None) -> bool:
    """The last update check is missing or older than a day. A time that cannot be read is no proof of anything (False)."""
    raw = _fw_value(firmware, "last_check")
    if not raw:
        return firmware is not None
    now = now or datetime.now(timezone.utc)
    for fmt in ("%a %b %d %H:%M:%S %Z %Y", "%a %b %d %H:%M:%S %Y", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            parsed = datetime.strptime(raw, fmt)
        except ValueError:
            continue
        return now - (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)) > STATUS_STALE
    return False


# ── what blocks, what must be acknowledged, what only warns ────────────────────────────────────────────────────

async def busy_reason(db: AsyncSession, host: OpnsenseHost, exclude_job: uuid.UUID | None = None) -> str | None:
    """Why this firewall may not be written now (someone else's work in the firewall or its cluster), or None. A code: maintenance | restore | cleanup | order | rollout | job."""
    try:
        await ensure_no_maintenance(db, [host])
    except HTTPException as exc:
        code = (exc.detail or {}).get("code") if isinstance(exc.detail, dict) else None
        return {ErrorCode.OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY.value: "maintenance", ErrorCode.OPEN_RESTORE_BLOCKS_DEPLOY.value: "restore",
                ErrorCode.OPEN_CLEANUP_BLOCKS_DEPLOY.value: "cleanup", ErrorCode.OPEN_ORDER_CHANGE_BLOCKS_DEPLOY.value: "order"}.get(code, "maintenance")
    ids = [h.id for h in await peers(db, host)]
    rollout = await db.scalar(select(RolloutRunHost.id).join(RolloutRun, RolloutRun.id == RolloutRunHost.run_id).where(
        RolloutRunHost.host_id.in_(ids), RolloutRun.status.in_(rollout_engine.ACTIVE), RolloutRunHost.status.in_(("queued", "running", "verifying"))).limit(1))
    if rollout is not None:
        return "rollout"
    if await runner.hosts_in_other_jobs(db, [host.id], exclude_job):
        return "job"
    return None


async def uses_acme(db: AsyncSession, host: OpnsenseHost) -> bool:
    return await db.scalar(select(AcmeAccount.id).where(AcmeAccount.host_id == host.id).limit(1)) is not None or \
        await db.scalar(select(AcmeCertificateRequest.id).where(AcmeCertificateRequest.host_id == host.id).limit(1)) is not None


async def host_blocks(db: AsyncSession, action: str, plugin: str, facts: Facts, *, exclude_job: uuid.UUID | None = None, with_read: bool = True, preview: bool = False) -> list[dict]:
    """What stops a write to this firewall right now. ``with_read``: also the checks that need the plugin list of the firewall (the preview and the step that
    has read it); the step's first look (P0) comes without them, because it has not read yet."""
    host, name = facts.host, facts.host.name
    blocks: list[dict] = []
    if not host.enabled or facts.online == "disabled":
        return [risk("plugin_host_disabled", host=name)]
    if facts.online == "offline":
        return [risk("plugin_host_offline", host=name)]
    what = await busy_reason(db, host, exclude_job)
    if what:
        blocks.append(risk("plugin_host_busy", host=name, what=what))
    if action == "remove":
        if plugin in PROTECTED_PLUGINS:
            blocks.append(risk("plugin_protected", plugin=plugin))
        if plugin == ACME_PLUGIN and await uses_acme(db, host):
            blocks.append(risk("plugin_used_by_opnexus", host=name, plugin=plugin))
    if with_read:
        slow = facts.read_status != "ok" and facts.reason == "timeout"
        if facts.read_status == "forbidden":
            blocks.append(risk("plugin_forbidden", host=name))
        elif slow:
            # The firewall did not answer the plugin list in time: it usually cannot reach the package mirror. Install needs the mirror, so it stays blocked. Lock,
            # unlock and remove need none: they are not blocked here (the preview warns), the step reads the list itself (patiently) and proves the result.
            if action == "install":
                blocks.append(risk("plugin_install_needs_mirror", host=name))
        elif facts.read_status != "ok":
            blocks.append(risk("plugin_unreadable", host=name, reason=facts.reason or "unusable"))
        elif action == "install" and not facts.installed and (facts.stale_since is not None or not facts.catalogue_known):
            blocks.append(risk("plugin_install_needs_mirror", host=name))         # an empty remote list means no mirror, not "no such plugin" and not "core outdated" (live test D2)
        elif action == "install" and not facts.installed:
            if facts.catalogue is None:
                blocks.append(risk("plugin_not_in_catalogue", host=name, plugin=plugin))
            if core_outdated(facts):
                blocks.append(risk("plugin_core_outdated", host=name, version=facts.product_version or _fw_value(facts.firmware, "product_version"),
                                   latest=_fw_value(facts.firmware, "product_latest")))
    if preview and with_read and action in ("lock", "unlock") and facts.read_status == "ok" and not facts.installed:
        blocks.append(risk("plugin_not_installed", host=name, plugin=plugin))      # nothing to lock or unlock (the plugin list may be the cached one)
    return blocks


def host_risks(action: str, plugin: str, facts: Facts, cluster_name: str | None) -> list[dict]:
    """What the person must acknowledge for this firewall (a code each; the dialog asks once per code)."""
    risks: list[dict] = []
    name = facts.host.name
    if action == "remove":
        risks.append(risk("plugin_remove_stops_services", plugin=plugin))
    if action in ("install", "remove") and facts.role == "MASTER":
        risks.append(risk("plugin_on_master", host=name, cluster=cluster_name or name))
    return risks


# ── the draft ──────────────────────────────────────────────────────────────────────────────────────────────────

def _int_in(value, low: int, high: int, field_name: str) -> int | None:
    if value in (None, ""):
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise api_error(422, ErrorCode.PLUGIN_JOB_INVALID, field=field_name)
    return value


def clean_options(options: dict | None, host_ids: list[uuid.UUID]) -> dict:
    options = options or {}
    canary = options.get("canary_host_id")
    if canary not in (None, ""):
        try:
            canary_id = uuid.UUID(str(canary))
        except ValueError:
            raise api_error(422, ErrorCode.PLUGIN_JOB_INVALID, field="canary_host_id") from None
        if canary_id not in host_ids:
            raise api_error(422, ErrorCode.PLUGIN_JOB_INVALID, field="canary_host_id")
        canary = str(canary_id)
    else:
        canary = None
    return {"canary_host_id": canary, "wave_size": _int_in(options.get("wave_size"), 1, runner.MAX_HOSTS, "wave_size"),
            "pause_after_wave": bool(options.get("pause_after_wave"))}


def _role_rank(role: str | None) -> int:
    return 0 if role == "BACKUP" else 2 if role == "MASTER" else 1


def plan_order(hosts: list[OpnsenseHost], roles: dict, options: dict) -> list[tuple[OpnsenseHost, int, int]]:
    """(firewall, wave, position). The nodes of one cluster stay together, BACKUP before MASTER; the canary (with its partner) is wave 0 alone; the rest follows in
    waves of ``wave_size`` firewalls (a cluster is never split). More than ``MAX_WAVES`` waves is refused by the caller."""
    groups: dict[str, list[OpnsenseHost]] = {}
    for host in sorted(hosts, key=lambda h: h.name.casefold()):
        groups.setdefault((host.cluster_name or host.name).casefold(), []).append(host)
    ordered = [sorted(members, key=lambda h: (_role_rank(roles.get(h.id)), h.name.casefold())) for _, members in sorted(groups.items())]
    canary = options.get("canary_host_id")
    if canary:
        ordered.sort(key=lambda members: 0 if any(str(h.id) == canary for h in members) else 1)
    size = options.get("wave_size")
    out, wave, in_wave, position = [], 0, 0, 0
    for index, members in enumerate(ordered):
        if index > 0 and ((canary and index == 1) or (size and in_wave + len(members) > size and in_wave > 0)):
            wave, in_wave = wave + 1, 0
        for host in members:
            out.append((host, wave, position))
            position += 1
            in_wave += 1
    return out


async def load_hosts(db: AsyncSession, host_ids: list[uuid.UUID]) -> list[OpnsenseHost]:
    if not host_ids or len(host_ids) != len(set(host_ids)) or len(host_ids) > MAX_PLUGIN_HOSTS:
        raise api_error(422, ErrorCode.PLUGIN_JOB_INVALID, field="host_ids")
    found = {h.id: h for h in (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.id.in_(host_ids)))).all()}
    if len(found) != len(host_ids):
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return [found[i] for i in host_ids]


def check_spec(kind: str, plugin: str) -> str:
    action = KIND_ACTION.get(kind)
    if action is None:
        raise api_error(422, ErrorCode.PLUGIN_JOB_INVALID, field="kind")
    if not isinstance(plugin, str) or not client.PLUGIN_NAME.fullmatch(plugin):
        raise api_error(422, ErrorCode.PLUGIN_JOB_INVALID, field="plugin")
    return action


async def roles_of(hosts: list[OpnsenseHost]) -> dict:
    try:
        statuses = await get_statuses(hosts)
    except Exception:  # noqa: BLE001 - the role is advice for the order, never a reason to fail
        return {}
    return {hid: s.get("carp_status") for hid, s in statuses.items()}


async def create_draft(db: AsyncSession, *, kind: str, plugin: str, host_ids: list[uuid.UUID], options: dict | None, actor: str, actor_id: uuid.UUID | None,
                       subject_extra: dict | None = None) -> FleetJob:
    action = check_spec(kind, plugin)
    hosts = await load_hosts(db, host_ids)
    options = clean_options(options, host_ids)
    roles = await roles_of(hosts)
    placed = plan_order(hosts, roles, options)
    if len({wave for _, wave, _ in placed}) > runner.MAX_WAVES:
        raise api_error(422, ErrorCode.PLUGIN_JOB_INVALID, field="wave_size")
    job = FleetJob(kind=kind, subject={"plugin": plugin, "host_count": len(placed), **(subject_extra or {})}, status="draft", options=options, acknowledged_risks=[], created_by=actor[:150], created_by_id=actor_id)
    db.add(job)
    await db.flush()
    items = []
    for host, wave, position in placed:
        read = inventory.cached_read(host)
        facts = facts_from_read(host, plugin, read)
        before = {"installed": facts.installed, "locked": facts.locked, "version": facts.version} if facts.read_status == "ok" else {}
        item = FleetJobItem(job_id=job.id, host_id=host.id, host_name=host.name, wave=wave, position=position, action=action, expected_before=before,
                            status="queued", result={}, before={}, after={})
        db.add(item)
        items.append(item)
    await db.flush()
    job.fingerprint = runner.fingerprint_of(job, items)
    await db.commit()
    await runner.audit(job, "create", "success", hosts=[i.host_name for i in items], wave_count=len({i.wave for i in items}))
    return job


# ── the preview ────────────────────────────────────────────────────────────────────────────────────────────────

async def _gather_facts(db: AsyncSession, plugin: str, hosts: list[OpnsenseHost], fresh: bool = False) -> dict[uuid.UUID, Facts]:
    """Facts of every firewall: the plugin list from the cache (one `info` read each at most), the role and the reachability, the update-check state of the firmware
    (a cached result on the firewall) and whether it runs a firmware job right now."""
    statuses = await get_statuses(hosts)

    async def one(host: OpnsenseHost) -> Facts:
        read = await inventory.read_host(host, fresh=fresh)
        facts = facts_from_read(host, plugin, read)
        if read.status != "ok" and read.reason == "timeout":
            known = inventory.last_known_read(host)
            if known is not None:
                facts = facts_from_read(host, plugin, known)
                facts.stale_since = known.fetched_at
        state = statuses.get(host.id, {})
        facts.online, facts.role = state.get("status", "unknown"), state.get("carp_status")
        if facts.online == "online":
            try:
                facts.firmware = await client.get_firmware_status(host)
            except OpnsenseAPIError:
                facts.firmware = None
            try:
                running = (await client.get_firmware_running(host)).get("status")
                facts.running = running if running in ("ready", "busy") else None
            except OpnsenseAPIError:
                facts.running = None
        return facts

    results = await inventory.gather_limited(hosts, one)
    return {f.host.id: f for f in results}


def _after_installed(action: str, facts: Facts) -> bool:
    """Is the plugin installed on this firewall once the job is done?"""
    return True if action == "install" else False if action == "remove" else facts.installed


async def preview_spec(db: AsyncSession, *, kind: str, plugin: str, hosts: list[OpnsenseHost], options: dict | None = None, subject: dict | None = None,
                       placed: list[tuple[OpnsenseHost, int, int]] | None = None, exclude_job: uuid.UUID | None = None, fresh: bool = False) -> dict:
    """The preview of a job that is not (necessarily) saved: one row per firewall plus blocks, risks and warnings. Reads the plugin cache, the roles and two cheap
    firmware GETs per firewall; writes nothing."""
    action = check_spec(kind, plugin)
    options = options or {}
    facts = await _gather_facts(db, plugin, hosts, fresh=fresh)
    if placed is None:
        placed = plan_order(hosts, {hid: f.role for hid, f in facts.items()}, options)
    target_ids = {h.id for h in hosts}
    # the partners of a pair that are not targets: what the pair will look like afterwards
    partners: dict[uuid.UUID, Facts | None] = {}
    for host in hosts:
        if host.cluster_name:
            for other in await peers(db, host):
                if other.id not in target_ids and other.enabled and other.id not in partners:
                    read = await inventory.read_host(other)
                    partners[other.id] = facts_from_read(other, plugin, read)
    blocks: list[dict] = []
    risks: list[dict] = []
    warnings: list[dict] = []
    rows = []
    versions = {f.host.id: (f.catalogue.version if f.catalogue else "") for f in facts.values()}
    old_versions = (subject or {}).get("old_versions") or {}
    for host, wave, position in placed:
        f = facts[host.id]
        blocks += await host_blocks(db, action, plugin, f, exclude_job=exclude_job, preview=True)
        risks += host_risks(action, plugin, f, host.cluster_name)
        change = will_change(action, f)
        new_version = (f.catalogue.version if f.catalogue else "") if action == "install" and not f.installed else f.version
        if action == "install" and f.catalogue and f.catalogue.tier == COMMUNITY_TIER and not f.installed:
            warnings.append(risk("plugin_community_tier", plugin=plugin))
        if f.stale_since is not None:
            warnings.append(risk("plugin_inventory_cached", host=host.name, minutes=max(0, int((datetime.now(timezone.utc) - f.stale_since).total_seconds() // 60))))
        elif f.read_status != "ok" and f.reason == "timeout" and action != "install":
            warnings.append(risk("plugin_inventory_unknown", host=host.name))
        if f.running == "busy":
            warnings.append(risk("plugin_firmware_busy", host=host.name, minutes=int(BUSY_PATIENCE.total_seconds() // 60)))
        if f.online == "online" and last_check_old(f.firmware):
            warnings.append(risk("plugin_status_stale", host=host.name))
        old = old_versions.get(str(host.id))
        if action == "install" and old and new_version and old != new_version and not f.installed:
            warnings.append(risk("plugin_reinstall_newer", host=host.name, plugin=plugin, version=new_version, old_version=old))
        rows.append({
            "host_id": str(host.id), "host_name": host.name, "cluster_name": host.cluster_name, "role": f.role, "wave": wave, "position": position,
            "action": action, "change": change, "online": f.online, "read_status": f.read_status, "inventory": "cached" if f.stale_since is not None else "live" if f.read_status == "ok" else "unknown", "installed": f.installed if f.read_status == "ok" else None,
            "locked": f.locked if f.read_status == "ok" else None, "version_before": f.version or None, "version_new": new_version or None,
            "flatsize": f.catalogue.flatsize if f.catalogue and action == "install" else None, "tier": f.catalogue.tier if f.catalogue else None,
            "comment": f.catalogue.comment if f.catalogue else None, "product_version": f.product_version or None,
            "firmware_status": _fw_value(f.firmware, "status") or None, "running": f.running,
        })
    # pairs: one node only, or both
    by_cluster: dict[str, list[tuple[OpnsenseHost, int, int]]] = {}
    for item in placed:
        if item[0].cluster_name:
            by_cluster.setdefault(item[0].cluster_name, []).append(item)
    for cluster, members in sorted(by_cluster.items()):
        nodes = [m[0] for m in members]
        others = [p for p in partners.values() if p is not None and p.host.cluster_name == cluster]
        for host in nodes:
            after = _after_installed(action, facts[host.id])
            for other in others:
                if other.read_status == "ok" and other.installed != after and action in ("install", "remove"):
                    warnings.append(risk("plugin_pair_will_differ", host=host.name, cluster=cluster, partner=other.host.name))
        if len(nodes) >= 2:
            backup = next((h.name for h in nodes if facts[h.id].role == "BACKUP"), nodes[0].name)
            master = next((h.name for h in nodes if facts[h.id].role == "MASTER"), nodes[-1].name)
            warnings.append(risk("plugin_ha_order", cluster=cluster, backup=backup, master=master))
    if action == "install" and len({v for v in versions.values() if v}) > 1:
        sample = [(h, v) for h, v in versions.items() if v]
        for hid, version in sample:
            other = next((o for o in sample if o[1] != version), None)
            if other is not None:
                warnings.append(risk("plugin_version_differs", host=facts[hid].host.name, plugin=plugin, version=version, other=facts[other[0]].host.name, other_version=other[1]))
    if action == "lock":
        warnings.append(risk("plugin_lock_holds_updates", plugin=plugin))
    token = digest(kind, plugin, sorted((r["host_id"], r["action"], r["change"], r["version_new"], r["version_before"], r["locked"], r["inventory"]) for r in rows),
                   sorted((r["host_id"], r["wave"], r["position"]) for r in rows))
    waves: dict[int, list[str]] = {}
    for r in rows:
        waves.setdefault(r["wave"], []).append(r["host_id"])
    return {"token": token, "kind": kind, "plugin": plugin, "action": action, "rows": rows, "waves": [waves[w] for w in sorted(waves)],
            "blocks": blocks, "risks": risks, "warnings": warnings,
            "can_execute": not blocks and any(r["change"] is not False for r in rows),
            "requires_acknowledgement": bool(risks), "acknowledge": sorted({r["code"] for r in risks})}


async def preview_job(db: AsyncSession, job: FleetJob, *, fresh: bool = False) -> dict:
    items = await runner.items_of(db, job.id)
    hosts = [h for h in [await db.get(OpnsenseHost, i.host_id) if i.host_id else None for i in items] if h is not None]
    if len(hosts) != len(items):
        raise api_error(409, ErrorCode.PLUGIN_JOB_STATE, state="host_gone")
    placed = [(h, i.wave, i.position) for h, i in zip(hosts, items)]
    return await preview_spec(db, kind=job.kind, plugin=job.subject["plugin"], hosts=hosts, options=job.options, subject=job.subject, placed=placed,
                              exclude_job=job.id, fresh=fresh)


# ── start, cancel, resume, undo, delete ────────────────────────────────────────────────────────────────────────

async def load_job(db: AsyncSession, job_id: uuid.UUID) -> FleetJob:
    job = await db.get(FleetJob, job_id)
    if job is None or job.kind not in KIND_ACTION:
        raise api_error(404, ErrorCode.PLUGIN_JOB_NOT_FOUND)
    return job


async def start_job(db: AsyncSession, job: FleetJob, *, actor: str, actor_id: uuid.UUID | None, preview_token: str, acknowledged_risks: list[str] | None) -> FleetJob:
    """Checks everything again under the caller's lock and sets the job running. Raises 409 for a job that is not a draft, a changed preview, a block or an
    acknowledgement that is not what the preview shows now; nothing is written to a firewall here (the runner does that, one step per round)."""
    if job.status != "draft":
        raise api_error(409, ErrorCode.PLUGIN_JOB_STATE, state=job.status)
    items = await runner.items_of(db, job.id)
    if runner.fingerprint_of(job, items) != job.fingerprint:
        raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    busy = await runner.hosts_in_other_jobs(db, [i.host_id for i in items], job.id)
    if busy:
        raise api_error(409, ErrorCode.PLUGIN_JOB_HOST_BUSY, hosts=", ".join(busy))
    try:
        plan = await preview_job(db, job)
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=job.subject.get("plugin", "")) from exc
    if plan["token"] != preview_token:
        raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    if plan["blocks"]:
        raise api_error(409, ErrorCode.PLUGIN_JOB_BLOCKED, reasons=", ".join(sorted({b["code"] for b in plan["blocks"]})))
    if not plan["can_execute"]:
        raise api_error(409, ErrorCode.PLUGIN_JOB_BLOCKED, reasons="nothing_to_change")
    seen, now = sorted(set(acknowledged_risks or [])), plan["acknowledge"]
    if now and not acknowledged_risks:
        raise api_error(409, ErrorCode.NETWORK_ACK_REQUIRED, reasons=", ".join(now))
    if seen != now:
        raise api_error(409, ErrorCode.NETWORK_ACK_STALE, seen=", ".join(seen) or "none", now=", ".join(now) or "none")
    job.status, job.acknowledged_risks, job.started_by, job.started_by_id, job.started_at = "running", now, actor[:150], actor_id, datetime.now(timezone.utc)
    job.current_wave, job.pause_reason, job.pause_detail, job.step_at = 0, None, None, None
    job.revision += 1
    await db.commit()
    runner.wake()
    await runner.audit(job, "start", "started", hosts=[i.host_name for i in items], acknowledged=now)
    return job


async def cancel_job(db: AsyncSession, job: FleetJob) -> FleetJob:
    if job.status in ("running", "paused", "awaiting_confirm", "draft"):
        return await runner.cancel(db, job)
    raise api_error(409, ErrorCode.PLUGIN_JOB_STATE, state=job.status)


async def resume(db: AsyncSession, job: FleetJob) -> FleetJob:
    """A paused job goes on. The targets are frozen: a changed set is refused. An item whose firewall step is still open (a HostOperation that is not closed) is not
    queued again: the person closes it first (Update Center), otherwise a second call could land on top of the first."""
    if job.status != "paused" or job.pause_reason == "cancel_requested":
        raise api_error(409, ErrorCode.PLUGIN_JOB_STATE, state=job.status)
    items = await runner.items_of(db, job.id)
    if runner.fingerprint_of(job, items) != job.fingerprint:
        raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    from app.models.host_operation import HostOperation
    open_ops = []
    for item in items:
        op = await db.get(HostOperation, item.host_operation_id) if item.status in runner.ATTENTION and item.host_operation_id else None
        if op is not None and op.status in ("starting", "submitted", "unknown"):
            open_ops.append(item.host_name)
    if open_ops:
        raise api_error(409, ErrorCode.PLUGIN_JOB_OPERATION_OPEN, hosts=", ".join(open_ops))
    again = await runner.resume_job(db, job)
    await db.commit()
    runner.wake()
    await runner.audit(job, "resume", "resumed", hosts=[i.host_name for i in again])
    return job


async def undo_draft(db: AsyncSession, job: FleetJob, *, actor: str, actor_id: uuid.UUID | None) -> FleetJob:
    """A NEW draft with the opposite action on the firewalls where this job did something (install <-> remove, lock <-> unlock). A job of its own: its own preview,
    acknowledgement and (when required) approval. It cannot bring back what a removal took with it (the old version, data on the disk): the preview says so."""
    if job.status in ("draft", "running", "awaiting_confirm"):
        raise api_error(409, ErrorCode.PLUGIN_JOB_STATE, state=job.status)
    items = [i for i in await runner.items_of(db, job.id) if i.status == "done" and i.host_id is not None]
    if not items:
        raise api_error(409, ErrorCode.PLUGIN_JOB_STATE, state="nothing_to_undo")
    action = INVERSE_ACTION[KIND_ACTION[job.kind]]
    old_versions = {str(i.host_id): (i.before or {}).get("version") for i in items if (i.before or {}).get("version")}
    return await create_draft(db, kind=ACTION_KIND[action], plugin=job.subject["plugin"], host_ids=[i.host_id for i in items], options=None, actor=actor, actor_id=actor_id,
                              subject_extra={"undo_of": str(job.id), **({"old_versions": old_versions} if action == "install" and old_versions else {})})


async def delete_draft(db: AsyncSession, job: FleetJob) -> None:
    if job.status != "draft":
        raise api_error(409, ErrorCode.PLUGIN_JOB_STATE, state=job.status)
    await db.delete(job)
    await db.commit()


# ── what the API shows ─────────────────────────────────────────────────────────────────────────────────────────

def item_view(item: FleetJobItem) -> dict:
    result = item.result or {}
    return {"id": str(item.id), "host_id": str(item.host_id) if item.host_id else None, "host_name": item.host_name, "wave": item.wave, "position": item.position,
            "action": item.action, "status": item.status, "phase": item.phase, "started_at": item.started_at, "finished_at": item.finished_at,
            "code": result.get("code"), "params": result.get("params") or {}, "log_excerpt": result.get("log_excerpt") or [], "attempts": result.get("attempts", 0),
            "before": item.before or {}, "after": item.after or {}, "host_operation_id": str(item.host_operation_id) if item.host_operation_id else None}


def job_view(job: FleetJob, items: list[FleetJobItem]) -> dict:
    counts: dict[str, int] = {}
    for item in items:
        counts[item.status] = counts.get(item.status, 0) + 1
    return {"id": str(job.id), "kind": job.kind, "action": KIND_ACTION.get(job.kind), "plugin": (job.subject or {}).get("plugin"), "undo_of": (job.subject or {}).get("undo_of"),
            "status": runner.public_status(job), "end_reason": job.end_reason, "pause_reason": job.pause_reason, "pause_detail": job.pause_detail, "current_wave": job.current_wave,
            "wave_count": len({i.wave for i in items}), "options": job.options, "acknowledged_risks": job.acknowledged_risks,
            "created_by": job.created_by, "created_at": job.created_at, "started_by": job.started_by, "started_at": job.started_at, "finished_at": job.finished_at,
            "counts": counts, "items": [item_view(i) for i in items]}
