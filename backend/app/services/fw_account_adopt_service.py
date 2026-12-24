"""Taking over the accounts and groups a firewall already has (1.47, B-2a, S6). Nothing is written to the firewall: central records and deployment rows only.

The generic ``object_adopt_service`` does not fit (memberships between two kinds, SSH keys, a name instead of a uuid as identity), so the accounts have their
own. The rules:

* The NAME is the identity. A name that a central object has already is LINKED (a deployment row with the live state, as the take-over of a deploy does), never
  duplicated. The next deploy then shows the difference, and nothing changes until somebody rolls out.
* What was taken over is marked ``needs_review`` when it carries full access, a SSH key or the administrator group: the first rollout to ANOTHER firewall asks for
  an acknowledgement (risk ``accounts_adopted_unreviewed``).
* An adopted account does not take over what OPNexus cannot know completely: group memberships in groups that are not central and the SSH keys stay as the
  firewall has them (``memberships_managed`` / ``ssh_keys_managed`` off) until somebody takes the field over.
* Refused, with a reason: system accounts and groups (root, www, admins ...), the account OPNexus works as and protected accounts, rows that could not be read,
  names that OPNexus would not accept, a name that is two central objects' case variant. No password, hash, key secret or one-time seed is ever read in (the wire
  reducers dropped them before this module sees a row)."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.fw_account import FwAccount, FwAccountDeployment, FwGroup, FwGroupDeployment
from app.models.host import OpnsenseHost
from app.services import audit_service, fw_account_guard as guard, fw_account_live, fw_account_service as svc, fw_account_wire as wire
from app.services.category_deploy_service import ADOPTED_MESSAGE as TAKEN_OVER_MESSAGE


class NotFoundOnHost(Exception):
    pass


class AlreadyManaged(Exception):
    """The firewall holds a deployment row of this name already (a second click, a second tab): taking it over again would write a second row."""

    def __init__(self, name: str):
        super().__init__(name)
        self.name = name


class NotAdoptable(Exception):
    def __init__(self, reasons: list[str]):
        super().__init__(", ".join(reasons))
        self.reasons = reasons


def _user_reasons(row: dict, live) -> list[str]:
    reasons = []
    if row.get("malformed"):
        return ["malformed"]
    if row.get("scope") == "system" or row["name"] == guard.ROOT:
        reasons.append("system_account")
    if row["name"] in live.mgmt.names:
        reasons.append("management_account")
    if not wire.valid_username(row["name"]):
        reasons.append("name_invalid")
    return reasons


def _group_reasons(row: dict) -> list[str]:
    if row.get("malformed"):
        return ["malformed"]
    reasons = []
    if row.get("scope") == "system" or row["name"] in wire.SYSTEM_GROUPS:
        reasons.append("system_group")
    if not wire.GROUPNAME.match(row["name"] or ""):      # the system groups are named above; only the form of the name decides here
        reasons.append("name_invalid")
    return reasons


async def _central_names(db: AsyncSession) -> tuple[dict[str, FwAccount], dict[str, FwGroup]]:
    accounts = (await db.scalars(select(FwAccount).options(selectinload(FwAccount.deployments), selectinload(FwAccount.member_of)))).all()
    groups = (await db.scalars(select(FwGroup).options(selectinload(FwGroup.deployments)))).all()
    return {a.username.lower(): a for a in accounts}, {g.name.lower(): g for g in groups}


async def list_unmanaged(db: AsyncSession, host: OpnsenseHost) -> dict:
    """What the firewall has that this host has no deployment of: ``{users: [...], groups: [...]}``. The rows hold the name, a few facts (full access, number of keys),
    the reasons it cannot be taken over and whether a central object of that name exists (the take-over then links). The read is recorded without content."""
    live = await fw_account_live.read(host)
    accounts, groups = await _central_names(db)
    users_out, groups_out = [], []
    for row in live.users:
        central = accounts.get((row.get("name") or "").lower())
        if central is not None and any(d.host_id == host.id for d in central.deployments):
            continue
        reasons = _user_reasons(row, live)
        users_out.append({"uuid": row["uuid"], "name": row["name"], "disabled": bool(row.get("disabled")), "reasons": reasons, "adoptable": not reasons,
                          "full_access": bool(not row.get("malformed") and guard.full_access(live.state, row["name"])), "ssh_keys": len(row.get("authorizedkeys") or []),
                          "central_id": str(central.id) if central else None})
    for row in live.groups:
        central = groups.get((row.get("name") or "").lower())
        if central is not None and any(d.host_id == host.id for d in central.deployments):
            continue
        reasons = _group_reasons(row)
        groups_out.append({"uuid": row["uuid"], "name": row["name"], "reasons": reasons, "adoptable": not reasons, "members": len(row.get("member") or []),
                           "central_id": str(central.id) if central else None})
    await fw_account_live.audit_view("unmanaged.view", host, len(users_out) + len(groups_out))
    return {"users": users_out, "groups": groups_out}


def _taken_over(model, fk: str, uuid_attr: str, obj, host: OpnsenseHost, remote_uuid: str, payload: dict):
    row = model(**{fk: obj.id, "host_id": host.id, "status": "success", "message": TAKEN_OVER_MESSAGE, uuid_attr: remote_uuid, "last_payload": payload,
                   "previous_payload": None, "ensure": "present"})
    row._skip_audit = True
    return row


async def adopt_group(db: AsyncSession, host: OpnsenseHost, live, name: str, central: dict[str, FwGroup]) -> tuple[FwGroup, bool]:
    row = live.group(name)
    if row is None:
        raise NotFoundOnHost(name)
    reasons = _group_reasons(row)
    if reasons:
        raise NotAdoptable(reasons)
    group = central.get(name.lower())
    if group is not None and any(d.host_id == host.id for d in group.deployments):
        raise AlreadyManaged(group.name)
    linked = group is not None
    if group is None:
        group = FwGroup(name=row["name"], description=row.get("description") or "", privileges=sorted(row.get("priv") or []),
                        source_networks=",".join(row.get("source_networks") or []), ensure="present",
                        needs_review=bool(guard.unrestricted_rights(live.state, row.get("priv") or [])), adopted_from_host_id=host.id)
        group.targets, group.groups, group.deployments = [host], [], []      # every relationship set: nothing is loaded lazily afterwards (async session)
        db.add(group)
        await db.flush()
        central[name.lower()] = group
        svc.group_revision(db, group, "Von der Firewall übernommen")
    elif host.id not in {h.id for h in group.targets}:
        group.targets = [*group.targets, host]
    db.add(_taken_over(FwGroupDeployment, "fw_group_id", "opnsense_fw_group_uuid", group, host, row["uuid"], fw_account_live.live_group_payload(row)))
    await db.flush()
    await audit_service.persist(kind="fw_group", action="adopt", status="accepted", entity_id=str(group.id), entity_name=group.name, host_id=str(host.id),
                                host_name=host.name, details={"linked": linked})
    return group, linked


async def adopt_account(db: AsyncSession, host: OpnsenseHost, live, name: str, central: dict[str, FwAccount], groups: dict[str, FwGroup]) -> tuple[FwAccount, bool]:
    row = live.user(name)
    if row is None:
        raise NotFoundOnHost(name)
    reasons = _user_reasons(row, live)
    if reasons:
        raise NotAdoptable(reasons)
    account = central.get(name.lower())
    if account is not None and any(d.host_id == host.id for d in account.deployments):
        raise AlreadyManaged(account.username)
    linked = account is not None
    payload = fw_account_live.live_user_payload(row, live)
    if account is None:
        live_groups = sorted(g["name"] for g in live.groups if not g.get("malformed") and row["uid"] and row["uid"] in (g.get("member") or ()))
        known = [groups[g.lower()] for g in live_groups if g.lower() in groups and g != wire.ADMINS_GROUP]
        complete = all(g.lower() in groups or g == wire.ADMINS_GROUP for g in live_groups)
        keys = row.get("authorizedkeys") or []
        full = guard.full_access(live.state, row["name"])
        account = FwAccount(
            username=row["name"], full_name=row.get("descr") or "", email=row.get("email") or "", comment=row.get("comment") or "", disabled=bool(row.get("disabled")),
            expires=wire.expires_from_wire(row.get("expires") or ""), shell=row.get("shell") or "", privileges=sorted(row.get("priv") or []),
            admin_group=wire.ADMINS_GROUP in live_groups, memberships_managed=complete, ssh_keys_managed=False, ssh_keys=list(keys)[:wire.MAX_KEYS], ensure="present",
            needs_review=bool(full or keys or wire.ADMINS_GROUP in live_groups), adopted_from_host_id=host.id)
        account.targets, account.groups, account.member_of, account.deployments = [host], [], known, []      # every relationship set: nothing is loaded lazily afterwards
        db.add(account)
        await db.flush()
        central[name.lower()] = account
        svc.account_revision(db, account, "Von der Firewall übernommen")
    elif host.id not in {h.id for h in account.targets}:
        account.targets = [*account.targets, host]
    dep = _taken_over(FwAccountDeployment, "fw_account_id", "opnsense_fw_account_uuid", account, host, row["uuid"], payload)
    dep.password_state = "unknown" if row.get("password_present") is None else ("set" if row.get("password_present") else "none")
    dep.otp_state = "unknown" if row.get("otp_present") is None else ("set" if row.get("otp_present") else "none")
    db.add(dep)
    await db.flush()
    await audit_service.persist(kind="fw_account", action="adopt", status="accepted", entity_id=str(account.id), entity_name=account.username, host_id=str(host.id),
                                host_name=host.name, details={"linked": linked})
    return account, linked


async def adopt_all(db: AsyncSession, host: OpnsenseHost) -> dict:
    """Every group first (the accounts' memberships point at them), then every account that can be taken over. Returns what was taken over and what was left."""
    live = await fw_account_live.read(host)
    accounts, groups = await _central_names(db)
    adopted, skipped = [], []
    for row in live.groups:
        if any(d.host_id == host.id for d in (groups.get((row.get("name") or "").lower()).deployments if groups.get((row.get("name") or "").lower()) else [])):
            continue
        try:
            group, linked = await adopt_group(db, host, live, row["name"], groups)
            adopted.append({"kind": "group", "id": str(group.id), "linked": linked})
        except NotAdoptable as exc:
            skipped.append({"kind": "group", "uuid": row["uuid"], "reasons": exc.reasons})
    for row in live.users:
        central = accounts.get((row.get("name") or "").lower())
        if central is not None and any(d.host_id == host.id for d in central.deployments):
            continue
        try:
            account, linked = await adopt_account(db, host, live, row["name"], accounts, groups)
            adopted.append({"kind": "account", "id": str(account.id), "linked": linked})
        except NotAdoptable as exc:
            skipped.append({"kind": "account", "uuid": row["uuid"], "reasons": exc.reasons})
    await db.commit()
    return {"adopted": adopted, "skipped": skipped}


async def adopt_one(db: AsyncSession, host: OpnsenseHost, kind: str, name: str):
    live = await fw_account_live.read(host)
    accounts, groups = await _central_names(db)
    if kind == "group":
        obj, linked = await adopt_group(db, host, live, name, groups)
    else:
        obj, linked = await adopt_account(db, host, live, name, accounts, groups)
    await db.commit()
    return obj, linked
