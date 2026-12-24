"""Loading and presenting the central firewall accounts and groups for the routers (1.47, B-2a). Database only."""
from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.errors import ErrorCode, api_error
from app.models.fw_account import FwAccount, FwAccountDeployment, FwGroup, FwGroupDeployment
from app.models.host import OpnsenseHost
from app.models.policy import DeviceGroup
from app.schemas.fw_account import FwAccountDeploymentRead, FwAccountRead, FwDeploymentRead, FwGroupRead, SshKeyRead
from app.services import fw_account_service as svc
from app.services.policy_service import effective_hosts, policy_lock


def account_options() -> list:
    return [selectinload(FwAccount.targets), selectinload(FwAccount.groups).selectinload(DeviceGroup.hosts), selectinload(FwAccount.member_of),
            selectinload(FwAccount.deployments).selectinload(FwAccountDeployment.host)]


def group_options() -> list:
    return [selectinload(FwGroup.targets), selectinload(FwGroup.groups).selectinload(DeviceGroup.hosts),
            selectinload(FwGroup.deployments).selectinload(FwGroupDeployment.host)]


async def load_account(db: AsyncSession, account_id: uuid.UUID) -> FwAccount:
    await policy_lock(db)
    account = await db.get(FwAccount, account_id, options=account_options(), populate_existing=True)
    if account is None:
        raise api_error(404, ErrorCode.ACCOUNTS_NOT_FOUND)
    return account


async def load_group(db: AsyncSession, group_id: uuid.UUID) -> FwGroup:
    await policy_lock(db)
    group = await db.get(FwGroup, group_id, options=group_options(), populate_existing=True)
    if group is None:
        raise api_error(404, ErrorCode.ACCOUNTS_GROUP_NOT_FOUND)
    return group


async def name_taken(db: AsyncSession, model, column, name: str, own_id: uuid.UUID | None = None) -> bool:
    query = select(model.id).where(func.lower(column) == name.lower())
    if own_id is not None:
        query = query.where(model.id != own_id)
    return await db.scalar(query.limit(1)) is not None


async def resolve_targets(db: AsyncSession, payload) -> tuple[list[OpnsenseHost], list[DeviceGroup]]:
    hosts = list((await db.scalars(select(OpnsenseHost).where(OpnsenseHost.id.in_(payload.target_host_ids)))).all())
    groups = list((await db.scalars(select(DeviceGroup).where(DeviceGroup.id.in_(payload.target_group_ids)).options(selectinload(DeviceGroup.hosts)))).all())
    if len(hosts) != len(set(payload.target_host_ids)) or len(groups) != len(set(payload.target_group_ids)):
        raise api_error(400, ErrorCode.EIN_ODER_MEHRERE_ZIELE_WURDEN_NICHT_GEFUNDEN)
    return hosts, groups


async def resolve_groups(db: AsyncSession, group_ids: list[uuid.UUID]) -> list[FwGroup]:
    found = list((await db.scalars(select(FwGroup).where(FwGroup.id.in_(group_ids)))).all()) if group_ids else []
    if len(found) != len(set(group_ids)):
        raise api_error(404, ErrorCode.ACCOUNTS_GROUP_NOT_FOUND)
    return found


def _results(obj, deployments, hosts_by_id) -> list[FwDeploymentRead]:
    return [FwDeploymentRead(host_id=d.host_id, host_name=hosts_by_id[d.host_id].name if d.host_id in hosts_by_id else "?", status=d.status, message=d.message,
                             revert_deadline=d.revert_deadline, drift_fields=svc.drift_fields(d), drift_checked_at=d.drift_checked_at) for d in deployments]


def _hosts_by_id(obj, deployments) -> dict:
    out = {h.id: h for h in effective_hosts(obj)}
    out.update({d.host_id: d.host for d in deployments if d.host is not None})
    return out


def group_to_read(group: FwGroup, member_count: int = 0) -> FwGroupRead:
    state, counts = svc.workflow(group, group.deployments)
    return FwGroupRead(
        id=group.id, name=group.name, description=group.description, privileges=list(group.privileges or []), source_networks=svc.networks_list(group),
        ensure=group.ensure, needs_review=group.needs_review, adopted_from_host_id=group.adopted_from_host_id, created_at=group.created_at, updated_at=group.updated_at,
        target_host_ids=[h.id for h in group.targets], target_group_ids=[g.id for g in group.groups], effective_host_ids=[h.id for h in effective_hosts(group)],
        member_count=member_count, workflow_state=state, workflow_counts=counts, deployments=_results(group, group.deployments, _hosts_by_id(group, group.deployments)))


def account_to_read(account: FwAccount) -> FwAccountRead:
    state, counts = svc.workflow(account, account.deployments)
    by_id = _hosts_by_id(account, account.deployments)
    deployments = [FwAccountDeploymentRead(
        host_id=d.host_id, host_name=by_id[d.host_id].name if d.host_id in by_id else "?", status=d.status, message=d.message, revert_deadline=d.revert_deadline,
        password_state=d.password_state, password_set_at=d.password_set_at, password_set_by=d.password_set_by, otp_state=d.otp_state, otp_set_at=d.otp_set_at,
        ensure=d.ensure, drift_fields=svc.drift_fields(d), drift_checked_at=d.drift_checked_at) for d in account.deployments]
    return FwAccountRead(
        id=account.id, username=account.username, full_name=account.full_name, email=account.email, comment=account.comment, disabled=account.disabled,
        expires=account.expires, shell=account.shell, privileges=list(account.privileges or []), admin_group=account.admin_group,
        memberships_managed=account.memberships_managed, ssh_keys_managed=account.ssh_keys_managed,
        ssh_keys=[SshKeyRead(type=k["type"], fingerprint=k["fingerprint"], comment=k.get("comment", "")) for k in svc.key_facts(account.ssh_keys or [])],
        group_ids=[g.id for g in account.member_of], ensure=account.ensure, needs_review=account.needs_review, adopted_from_host_id=account.adopted_from_host_id,
        created_at=account.created_at, updated_at=account.updated_at, target_host_ids=[h.id for h in account.targets], target_group_ids=[g.id for g in account.groups],
        effective_host_ids=[h.id for h in effective_hosts(account)], workflow_state=state, workflow_counts=counts, deployments=deployments)
