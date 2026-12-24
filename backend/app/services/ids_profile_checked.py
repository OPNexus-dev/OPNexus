"""The checked deploy of an IDS/IPS profile to ONE firewall (1.47 B-3): every check in front of the first write, in the order the other central objects have.

    load -> preview -> approval gate (R18) -> preview token -> firewall is a target -> no open deployment -> maintenance -> lease (one write at a time per firewall)
    -> read the firewall fresh and check it (blocks / risks) -> IPS switch needs the typed name -> every risk acknowledged -> management-path guard (IPS) -> push.

Nothing is written before the push itself. Waves (several firewalls in turns, a canary first) are a later step: this path rolls out to the firewall named in ``host_id``.
"""
from __future__ import annotations

import uuid
from typing import Any, Awaitable, Callable

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.models.ids_profile import IdsProfile, IdsProfileDeployment
from app.models.policy import DeviceGroup
from app.services import audit_service, fleet_job_runner, ids_management_guard, ids_profile_deploy_service as deploy, ids_profile_policy_service as policy, ids_profile_service, variables_service
from app.services.deploy_lease import resource_lease
from app.services.host_maintenance_service import ensure_no_maintenance
from app.services.opnsense_client import OpnsenseAPIError
from app.services.policy_service import effective_hosts, policy_lock


def load_options() -> list:
    return [selectinload(IdsProfile.targets), selectinload(IdsProfile.groups).selectinload(DeviceGroup.hosts),
            selectinload(IdsProfile.deployments).selectinload(IdsProfileDeployment.host)]


async def load_profile(db: AsyncSession, profile_id: uuid.UUID, *, lock: bool = True) -> IdsProfile:
    """``lock=False`` for the reads that write nothing (preview, target check, history): the policy lock is held until the end of the request, and the target check reads the
    firewall for seconds - with the lock every other IDS call (the preview of the same dialog!) would wait for it (UI acceptance U2 U29: review dialog stuck on "Loading")."""
    if lock:
        await policy_lock(db)
    profile = await db.get(IdsProfile, profile_id, options=load_options(), populate_existing=True)
    if not profile:
        raise api_error(404, ErrorCode.IDS_PROFILE_NOT_FOUND)
    return profile


def _codes(items: list[dict]) -> str:
    return ", ".join(sorted({i["code"] for i in items}))


async def deploy_host(db: AsyncSession, profile: IdsProfile, host: OpnsenseHost, targets: list[OpnsenseHost], *, acknowledged_risks: list[str] | None,
                      confirm_name: str | None, comment: str | None = None, after_check: Callable[[dict], None] | None = None,
                      job_id: uuid.UUID | None = None, redownload: bool = False) -> IdsProfileDeployment:
    """Everything after "the call names a firewall that is a target" (shared by the single deploy and the steps of a roll-out in waves): no open deployment, resolvable roles,
    maintenance, the lease, a FRESH read and check, the typed name for an IPS switch, the acknowledged risks, the management-path guard, then the write. ``after_check`` is
    called with the check result before anything is written (the roll-out uses it to compare against what the person acknowledged)."""
    own = next((d for d in profile.deployments if d.host_id == host.id), None)
    if deploy.is_open(own):
        raise api_error(409, ErrorCode.IDS_OPEN_DEPLOYMENT)
    busy = await fleet_job_runner.hosts_in_other_jobs(db, [host.id], job_id)          # a roll-out in waves (or another job) holds this firewall: the single path stays out
    if busy:
        raise api_error(409, ErrorCode.IDS_ROLLOUT_HOST_BUSY, hosts=", ".join(busy))
    if variables_service.is_skipped(deploy._build_payload, profile, host):
        raise api_error(409, ErrorCode.IDS_BLOCKED, hosts=host.name, codes="ids_interface_missing")
    variables_service.ensure_resolvable(deploy._build_payload, profile, [host])
    await ensure_no_maintenance(db, [host])
    acknowledged = sorted(set(acknowledged_risks or []))
    async with resource_lease("ids", host.id, ErrorCode.IDS_OPEN_DEPLOYMENT):
        try:
            live = await deploy.read_live(host)                   # fresh: this guards a real write
        except OpnsenseAPIError as exc:
            raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host.name) from exc
        result = await ids_profile_service.check_host(db, profile, host, {h.name for h in targets}, live=live)
        if result["status"] == "unavailable":
            raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host.name)
        if result["blocks"]:
            raise api_error(409, ErrorCode.IDS_BLOCKED, hosts=host.name, codes=_codes(result["blocks"]))
        codes = {r["code"] for r in result["risks"]}
        if "ids_mode_to_ips" in codes and (confirm_name or "").strip() != profile.name:
            raise api_error(409, ErrorCode.IDS_CONFIRM_NAME_REQUIRED)
        missing = sorted(codes - set(acknowledged))
        if missing:
            raise api_error(409, ErrorCode.IDS_RISK_NOT_ACKNOWLEDGED, codes=", ".join(missing))
        desired = deploy._build_payload(profile, host)
        if desired["mode"] == "ips" and desired["enabled"]:
            await ids_management_guard.checked(db, host, desired, desired["interfaces"], acknowledge_unknown="ids_management_unclear" in acknowledged)
        ctx = audit_service.context.get()
        if ctx is not None and (comment or "").strip():
            ctx["comment"] = comment.strip()
        if codes:
            await audit_service.persist(kind="ids_profile", action="risks_acknowledged", status="accepted", entity_id=str(profile.id), entity_name=profile.name,
                                        host_id=str(host.id), host_name=host.name, details={"acknowledged_risks": sorted(codes)})
        if after_check is not None:
            after_check(result)
        return await deploy.deploy_profile(db, profile, host, redownload=redownload)


async def deploy_checked(db: AsyncSession, profile_id: uuid.UUID, *, host_id: uuid.UUID | None, preview_token: str | None = None, acknowledged_risks: list[str] | None = None,
                         confirm_name: str | None = None, comment: str | None = None, gate: Callable[[Any], Awaitable[None]]) -> tuple[IdsProfile, OpnsenseHost]:
    profile = await load_profile(db, profile_id)
    plan = policy.preview(profile)
    await gate(profile)
    if preview_token is None or preview_token != plan["token"]:      # the token ties the call to the draft the person saw (1.47 review L1: none is as good as a stale one)
        raise api_error(409, ErrorCode.IDS_PREVIEW_STALE)
    targets = [h for h in effective_hosts(profile) if h.enabled]
    if not targets:
        raise api_error(400, ErrorCode.IDS_NO_TARGETS)
    if host_id is None and len(targets) == 1:
        host_id = targets[0].id                                    # a profile with ONE target: that firewall (live finding of the first test)
    if host_id is None:
        raise api_error(422, ErrorCode.IDS_HOST_REQUIRED)
    host = next((h for h in targets if h.id == host_id), None)
    if host is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    await deploy_host(db, profile, host, targets, acknowledged_risks=acknowledged_risks, confirm_name=confirm_name, comment=comment)
    await db.refresh(profile, attribute_names=["deployments"])
    for d in profile.deployments:
        await db.refresh(d, attribute_names=["host"])
    return profile, host
