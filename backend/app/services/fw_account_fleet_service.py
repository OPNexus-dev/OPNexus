"""The accounts of all firewalls side by side (1.47, B-2a, S6): who has an account where, whether it deviates from the central object, whether the
account came over by the HA sync of "Users and Groups". Reads every enabled firewall (at most 5 at a time, at most 100); nothing is stored. The read is recorded
without content (the number of firewalls and rows)."""
from __future__ import annotations

import asyncio

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.fw_account import FwAccount
from app.models.host import OpnsenseHost
from app.services import audit_service, fw_account_guard as guard, fw_account_live, fw_account_service as svc, fw_account_wire as wire, ha_sync_service
from app.services.fw_account_deploy_service import record_drift
from app.services.opnsense_client import AccountsListTooLarge, OpnsenseAPIError

MAX_HOSTS = 100
PARALLEL = 5


def _status(exc: Exception) -> str:
    if fw_account_live.is_forbidden(exc):
        return "forbidden"
    if fw_account_live.is_unsupported(exc):
        return "unsupported"
    if isinstance(exc, AccountsListTooLarge):
        return "too_large"
    return "unreadable"


async def _read(host: OpnsenseHost, gate: asyncio.Semaphore):
    async with gate:
        try:
            return host, await fw_account_live.read(host), None
        except OpnsenseAPIError as exc:
            return host, None, _status(exc)


def _rolled_out_here(dep) -> bool:
    """OPNexus rolled this account out to the firewall and it is settled there (the same test as ``_deviates``)."""
    return dep is not None and dep.status == "success" and dep.ensure == "present" and bool(dep.last_payload)


def _deviates(account: FwAccount, host: OpnsenseHost) -> bool | None:
    """The answer of the reading just made (``svc.drift_of``, stored on the deployment): None when the account was never rolled out there or is not settled."""
    dep = next((d for d in account.deployments if d.host_id == host.id), None)
    if dep is None or dep.status != "success" or dep.ensure != "present" or not dep.last_payload:
        return None
    return bool(dep.drift_fields)


async def fleet(db: AsyncSession) -> dict:
    hosts = list((await db.scalars(select(OpnsenseHost).where(OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name).limit(MAX_HOSTS))).all())
    centrals = {a.username.lower(): a for a in (await db.scalars(select(FwAccount))).all()}
    for account in centrals.values():
        await db.refresh(account, attribute_names=["deployments"])
    gate = asyncio.Semaphore(PARALLEL)
    results = await asyncio.gather(*(_read(h, gate) for h in hosts))
    host_rows, accounts, stale, missing = [], {}, set(), {}
    for host, live, problem in results:
        role = None
        if live is not None and host.cluster_name:
            try:
                role = (await ha_sync_service.sync_role(db, host, ha_sync_service.USERS)).role
            except OpnsenseAPIError:
                role = "unknown"
        host_rows.append({"id": str(host.id), "name": host.name, "status": problem or "ok", "accounts": len(live.users) if live else 0,
                          "management_account": live.mgmt.name if live else None, "ha_sync_role": role})
        if live is None:
            continue
        # The deviation of every central account that was rolled out here (ONE definition, ``svc.drift_of``; kept on the deployment so the list and the rollout tab show the same)
        for account in centrals.values():
            dep = next((d for d in account.deployments if d.host_id == host.id), None)
            found = live.user(account.username)
            if found is None and _rolled_out_here(dep):
                missing.setdefault(account.username.lower(), []).append(str(host.id))       # rolled out here and gone from the firewall: removed by hand
            drift = svc.drift_of(dep, fw_account_live.live_user_payload(found, live) if found else None)
            if drift is not None:
                if await record_drift(db, dep, drift, found):
                    await db.commit()                                    # the row lock of the recording is held no longer than the write itself
                else:
                    stale.add((account.id, host.id))                     # the account was changed while the firewall was read: no statement about it this time
        for row in live.users:
            if row.get("malformed"):
                continue
            entry = accounts.setdefault(row["name"].lower(), {"name": row["name"], "central_id": None, "hosts": {}, "missing_on": []})
            account = centrals.get(row["name"].lower())
            entry["central_id"] = str(account.id) if account else None
            entry["hosts"][str(host.id)] = {
                "disabled": bool(row.get("disabled")), "full_access": guard.full_access(live.state, row["name"]), "ssh_keys": len(row.get("authorizedkeys") or []),
                "expired": wire.is_expired(row.get("expires") or ""), "system": row.get("scope") == "system",
                "password_present": row.get("password_present"), "otp_present": row.get("otp_present"), "api_key_count": row.get("api_key_count"),
                "deviates": None if account is None or (account.id, host.id) in stale else _deviates(account, host),
                "via_ha_sync": role == "receiver"}
    for key, host_ids in missing.items():
        # "Missing on the firewall (removed by hand)": the comparison says so instead of "no account here" for a firewall the account was rolled out to. An account that is gone
        # from every firewall it was rolled out to is still a row, so the person sees what was removed.
        account = centrals[key]
        entry = accounts.setdefault(key, {"name": account.username, "central_id": str(account.id), "hosts": {}, "missing_on": []})
        entry["central_id"] = str(account.id)
        entry["missing_on"] = sorted(host_ids)
    await db.commit()
    await audit_service.persist(kind="fw_account", action="fleet.view", status="ok", details={"hosts": len(hosts), "rows": len(accounts)})
    return {"hosts": host_rows, "accounts": sorted(accounts.values(), key=lambda a: a["name"].lower()), "truncated": len(hosts) >= MAX_HOSTS}
