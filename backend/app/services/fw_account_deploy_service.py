"""Rolling firewall accounts and groups out (1.47, B-2a): check, write, confirm, take back.

One engine for both kinds (``ACCOUNT`` and ``GROUP`` are small adapters); the write goes through the shared path ``deploy_flow.push_to_host``, so the safety
property of every deploy holds: an intent record is committed BEFORE the first call, the confirmation window is armed, the sweeper takes an unconfirmed
change back. What is specific to accounts:

* **The name is the identity.** The uuid differs on every firewall, so every write first finds the account/group by its NAME in a fresh reading; the stored
  uuid is a hint. A same-named object that OPNexus did not make is TAKEN OVER (a deployment row holding its live state first, so the way back restores it).
* **The guard** (``fw_account_guard.evaluate``, a pure function) runs twice: on every target before ANY write (nothing is written when one target is
  blocked) and again fresh right before each write. A block is never acknowledged away; risks are (by code, ``acknowledged_risks``).
* **Confirming re-reads the firewall** (``verify_before_confirm``): the management account still has what it had, a human administrator is still there if one
  was, and the account is as deployed. Otherwise the row stays open and the sweeper takes it back (an aussperren while confirming is excluded).
* **No secret.** A new account gets a random password nobody knows (``scrambled_password``); taking a deleted account back re-creates it the same way
  (``password_state = reset_required``). Passwords, OTP seeds and API keys are never in a payload, a deployment row, a message or the audit trail.
* Delete (``ensure = absent``, ``remove``) is a deploy like any other: confirmation window, way back (re-create without password, keys and OTP)."""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Awaitable, Callable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.fw_account import FwAccount, FwAccountDeployment, FwGroup, FwGroupDeployment
from app.models.host import OpnsenseHost
from app.services import audit_service, fw_account_guard as guard, fw_account_live, fw_account_service as svc, fw_account_wire as wire, ha_sync_service, opnsense_client
from app.services.audit_service import tracked_rollback
from app.services.category_deploy_service import TAKEN_OVER_MESSAGE
from app.services.deploy_flow import push_to_host
from app.services.fw_account_live import Live
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError
from app.services.policy_service import effective_hosts

PASSWORD_RESET = "reset_required"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _build_payload(account: FwAccount, host: OpnsenseHost | None = None) -> dict:
    """The audit trail asks for this (``requested_payload`` of a deploy entry): the account WITHOUT the memberships (their gids are per firewall)."""
    return svc.account_payload(account, None)


# ── The two kinds ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Adapter:
    kind: str
    fk: str
    uuid_attr: str
    name: Callable
    find: Callable[[Live, str], dict | None]
    payload: Callable
    live_payload: Callable
    ops: Callable
    add: Callable[..., Awaitable]
    set: Callable[..., Awaitable]
    delete: Callable[..., Awaitable]
    dep_model: type
    secret_state: bool = False        # the deployment row carries password/OTP states (accounts)


def _account_ops(account: FwAccount, live: Live) -> list:
    if account.ensure == "absent":
        return [guard.AccountDelete(account.username)] if live.user(account.username) else []
    memberships = frozenset(svc.account_group_names(account)) if account.memberships_managed else None
    keys = frozenset(wire.fingerprints(account.ssh_keys or [])) if account.ssh_keys_managed else None
    return [guard.AccountUpsert(account.username, account.disabled, wire.expires_to_wire(account.expires), frozenset(account.privileges or ()), account.shell, keys, memberships)]


def _group_ops(group: FwGroup, live: Live) -> list:
    if group.ensure == "absent":
        return [guard.GroupDelete(group.name)] if live.group(group.name) else []
    return [guard.GroupUpsert(group.name, frozenset(group.privileges or ()), tuple(svc.networks_list(group)))]


ACCOUNT = Adapter(
    "fw_account", "fw_account_id", "opnsense_fw_account_uuid", lambda o: o.username, lambda live, name: live.user(name),
    lambda obj, live: svc.account_payload(obj, live.gids()), lambda row, live: fw_account_live.live_user_payload(row, live), _account_ops,
    lambda host, payload: opnsense_client.add_fw_user(host, payload), lambda host, uuid_, payload: opnsense_client.set_fw_user(host, uuid_, payload),
    lambda host, uuid_: opnsense_client.del_fw_user(host, uuid_), FwAccountDeployment, secret_state=True)
GROUP = Adapter(
    "fw_group", "fw_group_id", "opnsense_fw_group_uuid", lambda o: o.name, lambda live, name: live.group(name),
    lambda obj, live: svc.group_payload(obj), lambda row, live: fw_account_live.live_group_payload(row), _group_ops,
    lambda host, payload: opnsense_client.add_fw_group(host, payload), lambda host, uuid_, payload: opnsense_client.set_fw_group(host, uuid_, payload),
    lambda host, uuid_: opnsense_client.del_fw_group(host, uuid_), FwGroupDeployment)


def adapter_of(obj) -> Adapter:
    return ACCOUNT if isinstance(obj, FwAccount) else GROUP


def _remote_uuid(adapter: Adapter, dep) -> str | None:
    return getattr(dep, adapter.uuid_attr)


# ── The check of one firewall (live, read only) ──────────────────────────────────────────────────────────────────────────────────

@dataclass
class HostCheck:
    host: OpnsenseHost
    status: str = "ok"                              # ok | unavailable | blocked
    live: Live | None = None
    row: dict | None = None
    payload: dict | None = None
    findings: list = field(default_factory=list)
    takes_over: bool = False
    guard_before: dict | None = None
    changes: list = field(default_factory=list)
    access_after: dict | None = None
    drift: list | None = None                       # fields changed by hand since OPNexus rolled it out (None: nothing can be said, [] none)

    @property
    def blocks(self) -> list:
        return guard.blocks(self.findings)

    @property
    def risks(self) -> list:
        return guard.risks(self.findings)

    @property
    def warnings(self) -> list:
        return guard.warnings(self.findings)


def _find(level: str, code: str, **params) -> dict:
    return {"code": code, "params": params, "level": level}


_diff = svc.diff_payload             # one definition of "this field differs" for the check, the deploy and the drift marker


def _changes(live_payload: dict | None, payload: dict) -> list[dict]:
    """Field by field what changes on the firewall. Keys are shown as a COUNT (the keys themselves are no secret, but long): see the fingerprints of the object."""
    out = []
    for key in sorted(payload):
        before = (live_payload or {}).get(key)
        if before is None or _diff({key: before}, {key: payload[key]}):
            if key == "authorizedkeys":
                out.append({"field": key, "before": len([x for x in (before or "").splitlines() if x]) if before is not None else None,
                            "after": len([x for x in payload[key].splitlines() if x]), "kind": "count"})
            else:
                out.append({"field": key, "before": before, "after": payload[key]})
    return out


def _right_ids(value) -> list[str]:
    """The rights of a ``priv`` value: the list the firewall answers with, or the comma separated text OPNexus sends."""
    if isinstance(value, str):
        return [p.strip() for p in value.split(",") if p.strip()]
    return [str(p) for p in value] if isinstance(value, (list, tuple, set)) else []


def _name_rights(changes: list[dict], privileges: list[dict]) -> None:
    """The readable names of the rights in a change of the ``priv`` field (``names``: right id -> name of the catalogue of THIS firewall; an id the catalogue does not know is left out
    and shown as the id)."""
    names = {p["id"]: p["name"] for p in privileges if isinstance(p, dict) and p.get("id") and p.get("name")}
    for change in changes:
        if change["field"] == "priv":
            found = {i: names[i] for i in {*_right_ids(change.get("before")), *_right_ids(change.get("after"))} if i in names}
            if found:
                change["names"] = found


def _name_groups(changes: list[dict], groups: list[dict]) -> None:
    """The names of the groups in a change of ``group_memberships`` (``names``: gid -> group name on THIS firewall; a gid it does not know is shown as the id)."""
    names = {str(g["gid"]): g["name"] for g in groups if isinstance(g, dict) and g.get("gid") and g.get("name") and not g.get("malformed")}
    for change in changes:
        if change["field"] == "group_memberships":
            found = {i: names[i] for i in {*_right_ids(change.get("before")), *_right_ids(change.get("after"))} if i in names}
            if found:
                change["names"] = found


async def check_host(db: AsyncSession, adapter: Adapter, obj, host: OpnsenseHost, *, target_names: set[str] | None = None, record: bool = True) -> HostCheck:
    """``record=False``: a reading only to show something (the request for an approval): nothing is written to the deployment."""
    check = HostCheck(host)
    try:
        live = await fw_account_live.read(host)
    except OpnsenseAPIError as exc:
        if fw_account_live.is_forbidden(exc):
            check.findings.append(_find("block", "accounts_forbidden", host=host.name))
        elif fw_account_live.is_unsupported(exc):
            check.findings.append(_find("block", "accounts_unsupported", host=host.name))
        elif isinstance(exc, opnsense_client.AccountsListTooLarge):
            check.findings.append(_find("block", "accounts_list_too_large", host=host.name, limit=wire.MAX_ROWS))
        else:
            check.status = "unavailable"
            check.findings.append(_find("block", "accounts_host_unreadable", host=host.name))
        check.status = "unavailable" if check.status == "unavailable" else "blocked"
        return check
    check.live = live
    name = adapter.name(obj)
    check.row = adapter.find(live, name)
    ops = adapter.ops(obj, live)
    sources = await fw_account_live.own_sources(host) if (live.has_networks() or any(isinstance(o, guard.GroupUpsert) and o.source_networks for o in ops)) else None
    check.findings.extend(guard.evaluate(live.state, ops, live.mgmt, host=host.name, own_sources=sources))
    if obj.ensure == "present":
        check.findings.extend(_context_findings(adapter, obj, live, host, check.row))
        try:
            check.payload = adapter.payload(obj, live)
        except KeyError:
            check.payload = None
    else:
        check.payload = {"name": name}
    live_payload = adapter.live_payload(check.row, live) if check.row else None
    dep_here = next((d for d in obj.deployments if d.host_id == host.id), None)
    check.drift = svc.drift_of(dep_here, live_payload) if obj.ensure == "present" else None
    if check.drift is not None and record:
        await record_drift(db, dep_here, check.drift, check.row if adapter.secret_state else None)
    if check.row is not None and check.payload is not None and obj.ensure == "present":
        dep = dep_here
        if dep is None or not _remote_uuid(adapter, dep):
            check.takes_over = True
            check.findings.append(_find("risk", "accounts_will_take_over", host=host.name, name=name, fields=_diff(live_payload, check.payload)))
        check.changes = _changes(live_payload, check.payload)
    elif obj.ensure == "present" and check.payload is not None:
        check.changes = _changes(None, check.payload)
    _name_rights(check.changes, live.privileges)
    _name_groups(check.changes, live.groups)
    await _ha_findings(db, adapter, host, live, check, target_names or {host.name})
    after = guard.apply(live.state, ops)
    mgmt_rights = {n: sorted(guard.effective(live.state, n)) for n in sorted(live.mgmt.names) if n in live.state.accounts}
    humans_before = guard.human_admins(live.state, live.mgmt)
    check.guard_before = {"humans": len(humans_before), "mgmt": live.mgmt.name, "mgmt_rights": mgmt_rights}
    check.access_after = {
        "management_account": live.mgmt.name, "management_ok": bool(live.mgmt.name and not any(f["code"].startswith("accounts_mgmt_") for f in check.blocks)),
        "administrators": guard.human_admins(after, live.mgmt)[:20], "administrators_before": humans_before[:20],
        "lost": sorted({r for n in mgmt_rights for r in guard.lost(guard.effective(live.state, n), guard.effective(after, n))}),
    }
    if check.blocks:
        check.status = "blocked"
    return check


async def record_drift(db: AsyncSession, dep, fields: list[str], row: dict | None = None) -> bool:
    """Keep what a reading of the firewall found (the list, the rollout tab and the comparison all show THIS): the names of the fields changed by hand, empty when none, and
    - for an account - whether a second factor is set (``row`` = the user as read; the sign-in tab says the same as the comparison). Only these facts are written, never
    audited as a deploy.

    The reading took seconds to minutes; the deployment as it was LOADED is what it was judged against. The row is locked and compared with that state first: a deploy,
    a confirm, a rollback or a new second factor that finished meanwhile makes the reading stale, and a stale reading must not write (a false "deviates", a second factor
    that was just set shown as "none"). Returns False then (nothing written; the next reading records it), True when it was kept."""
    model = type(dep)
    basis = (dep.status, dep.ensure, dep.deployed_at, copy.deepcopy(dep.last_payload), getattr(dep, "otp_state", None))
    columns = [model.status, model.ensure, model.deployed_at, model.last_payload] + ([model.otp_state] if hasattr(model, "otp_state") else [])
    current = (await db.execute(select(*columns).where(model.id == dep.id).with_for_update())).one_or_none()
    if current is None or tuple(current) != (basis if hasattr(model, "otp_state") else basis[:4]):
        return False
    dep.drift_fields = sorted(fields) or None
    dep.drift_checked_at = _now()
    if row is not None and row.get("otp_present") is not None and hasattr(dep, "otp_state"):
        dep.otp_state = "set" if row["otp_present"] else "none"
    dep._skip_audit = True
    try:
        await db.flush()
    finally:
        dep._skip_audit = False
    return True


def _context_findings(adapter: Adapter, obj, live: Live, host: OpnsenseHost, row: dict | None) -> list[dict]:
    out = []
    name = adapter.name(obj)
    catalogue = {p["id"] for p in live.privileges}
    if catalogue:
        for priv in sorted(set(obj.privileges or [])):
            if priv not in catalogue:
                out.append(_find("block", "accounts_priv_unknown", host=host.name, priv=priv))
    if adapter is ACCOUNT:
        if obj.memberships_managed:
            for group in obj.member_of:
                if live.group(group.name) is None:
                    out.append(_find("block", "accounts_group_not_on_host", host=host.name, group=group.name))
            if obj.admin_group and live.group(wire.ADMINS_GROUP) is None:
                out.append(_find("block", "accounts_group_not_on_host", host=host.name, group=wire.ADMINS_GROUP))
        if obj.needs_review and obj.adopted_from_host_id != host.id:
            out.append(_find("risk", "accounts_adopted_unreviewed", host=host.name, name=name, origin=str(obj.adopted_from_host_id or "")))
        if row is None:
            out.append(_find("warning", "accounts_password_not_set", host=host.name, name=name))
        if obj.ssh_keys and obj.ssh_keys_managed:
            out.append(_find("warning", "accounts_ssh_needs_service", host=host.name, name=name))
    elif obj.needs_review and obj.adopted_from_host_id != host.id:
        out.append(_find("risk", "accounts_adopted_unreviewed", host=host.name, name=name, origin=str(obj.adopted_from_host_id or "")))
    return out


async def _ha_findings(db: AsyncSession, adapter: Adapter, host: OpnsenseHost, live: Live, check: HostCheck, target_names: set[str]) -> None:
    """The item "Users and Groups" copies the accounts WITH hashes to the partner: writing to the node that only RECEIVES it is undone by the next sync."""
    sync = await ha_sync_service.sync_role(db, host, ha_sync_service.USERS)
    if sync.role == "receiver" and sync.source_host not in target_names:
        check.findings.append(_find("block", "accounts_ha_sync_receiver", host=host.name, source=sync.source_host))
    elif sync.role == "unknown":
        check.findings.append(_find("warning", "accounts_ha_sync_unclear", host=host.name, unreadable=", ".join(sync.unreadable) or host.name))
    elif sync.role == "source" and host.cluster_name:
        nodes = list((await db.scalars(select(OpnsenseHost).where(OpnsenseHost.cluster_name == host.cluster_name, OpnsenseHost.enabled.is_(True))
                                       .order_by(OpnsenseHost.name))).all())
        received = await ha_sync_service.receiver_items(nodes)
        receivers = [n for n in nodes if n.name != host.name and ha_sync_service.USERS in received.get(n.name, ())]
        names = sorted(n.name for n in receivers if n.name not in target_names)
        if names:
            check.findings.append(_find("warning", "accounts_sync_copies_to_partner", host=host.name, receivers=", ".join(names)))
        hints = {k["key_hint"] for k in (live.api_keys or [])}
        lost = sorted(n.name for n in receivers if n.api_key and n.api_key[-6:] not in hints)
        if lost and live.api_keys is not None:
            check.findings.append(_find("warning", "accounts_ha_sync_drops_management_key", host=host.name, source=host.name, receiver=", ".join(lost)))


async def check_all(db: AsyncSession, obj, hosts: list[OpnsenseHost]) -> list[HostCheck]:
    adapter = adapter_of(obj)
    names = {h.name for h in hosts if h.enabled}        # the hosts of THIS call (a wave), not of the whole account: a receiver is only written when its source is written with it
    return [await check_host(db, adapter, obj, host, target_names=names) for host in hosts]


def view(finding: dict) -> dict:
    """A finding as the web interface gets it: ``{code, params}``, a list in the parameters written as one text (the texts are sentences with a placeholder)."""
    return {"code": finding["code"], "params": {k: ", ".join(map(str, v)) if isinstance(v, (list, tuple, set, frozenset)) else v for k, v in finding["params"].items()}}


def check_dict(check: HostCheck) -> dict:
    return {"host_id": str(check.host.id), "host_name": check.host.name, "status": check.status,
            "blocks": [view(f) for f in check.blocks], "risks": [view(f) for f in check.risks], "warnings": [view(f) for f in check.warnings],
            "changes": check.changes, "access_after": check.access_after, "exists_on_host": check.row is not None, "takes_over": check.takes_over,
            "drift": check.drift or []}


# ── Refusing before anything is written ────────────────────────────────────────────────────────────────────────────────────────────

def _codes(findings: list) -> list[str]:
    return sorted({f["code"] for f in findings})


def refuse_blocks(checks: list[HostCheck]) -> None:
    bad = [c for c in checks if c.blocks]
    if bad:
        first = bad[0]
        raise api_error(409, ErrorCode.ACCOUNTS_BLOCKED, host=first.host.name, codes=_codes(first.blocks),
                        hosts=[c.host.name for c in bad], findings=[view(f) for c in bad for f in c.blocks][:20])


def require_risks_acknowledged(checks: list[HostCheck], acknowledged: list[str] | None) -> None:
    needed = sorted({f["code"] for c in checks for f in c.risks})
    if needed and not set(needed) <= set(acknowledged or []):
        raise api_error(409, ErrorCode.ACCOUNTS_RISKS_NOT_ACKNOWLEDGED, risks=needed)


# ── The write ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _record_take_over(db: AsyncSession, adapter: Adapter, obj, host: OpnsenseHost, check: HostCheck):
    """The firewall already has this name and OPNexus did not make it: record the live state as the deployment first (nothing is written), so that the way back
    restores the old content and never deletes what somebody else made."""
    row = adapter.dep_model(**{adapter.fk: obj.id, "host_id": host.id, "status": "success", "message": TAKEN_OVER_MESSAGE, adapter.uuid_attr: check.row["uuid"],
                               "last_payload": adapter.live_payload(check.row, check.live), "previous_payload": None, "ensure": "present"})
    db.add(row)
    row._skip_audit = True
    await db.flush()
    row._skip_audit = False
    await audit_service.persist_planned(db, kind=adapter.kind, action="adopt", status="accepted", entity_id=str(obj.id), entity_name=adapter.name(obj),
                                host_id=str(host.id), host_name=host.name, details={"remote_uuid": check.row["uuid"]})
    return row


async def _noop() -> None:
    return None


async def _write_to_host(db: AsyncSession, adapter: Adapter, obj, host: OpnsenseHost, check: HostCheck):
    existing = await db.scalar(select(adapter.dep_model).where(getattr(adapter.dep_model, adapter.fk) == obj.id, adapter.dep_model.host_id == host.id))
    live_row = check.row
    payload = check.payload
    absent = obj.ensure == "absent"

    if absent and live_row is None:
        if existing is not None:
            await db.delete(existing)           # it is not there (any more): nothing to take off
        return None
    if existing is not None and existing.status in svc.OPEN:
        return existing
    if (not absent and existing is not None and live_row is not None and existing.status in ("success", "reverted") and existing.last_payload == payload
            and not _diff(adapter.live_payload(live_row, check.live), payload)):
        existing.status, existing.message, existing.revert_deadline, existing.deployed_at = "success", None, None, _now()
        existing.drift_fields, existing.drift_checked_at = None, _now()
        return existing
    if existing is None and live_row is not None:
        existing = await _record_take_over(db, adapter, obj, host, check)
        if not absent and not _diff(adapter.live_payload(live_row, check.live), payload):
            return existing                                                    # already exactly like this on the firewall
    if existing is not None:
        existing.guard_before = check.guard_before
        existing.ensure = obj.ensure
    prior_uuid = live_row["uuid"] if live_row else None
    prior_live_payload = adapter.live_payload(live_row, check.live) if live_row else None

    async def write(uuid_):
        if absent:
            await adapter.delete(host, uuid_)
            return uuid_
        if uuid_:
            await adapter.set(host, uuid_, payload)
            return uuid_
        result = await adapter.add(host, payload)
        new_uuid = result.get("uuid") if isinstance(result, dict) else None
        if not new_uuid:
            raise OpnsenseAmbiguousError("Firewall hat keine UUID zurückgegeben; Stand manuell prüfen")
        return new_uuid

    created = existing is None
    await audit_service.planned_written(db)      # the push commits the take-over recorded above
    make = lambda **fields: adapter.dep_model(**{adapter.fk: obj.id}, host_id=host.id, ensure=obj.ensure, guard_before=check.guard_before, **fields)  # noqa: E731
    dep = await push_to_host(db, existing=existing, uuid_attr=adapter.uuid_attr, make=make, prior_uuid=prior_uuid, prior_live_payload=prior_live_payload,
                             payload=payload, write=write, apply=_noop)
    if adapter.secret_state and not absent and created and dep.status == "pending":
        dep.password_state = "scrambled"
        dep.otp_state = "none"                                             # a new account has no second factor
    if dep is not None:
        dep.drift_fields, dep.drift_checked_at = None, _now()             # written fresh: the firewall holds what OPNexus sent (the confirmation reads it back)
    return dep


async def deploy(db: AsyncSession, obj, hosts: list[OpnsenseHost], *, acknowledged_risks: list[str] | None = None, comment: str | None = None) -> list:
    """Check every target, refuse when one is blocked or a risk is not acknowledged, then write to the targets one after the other (the guard fresh before each)."""
    from app.services.host_maintenance_service import ensure_no_maintenance
    adapter = adapter_of(obj)
    await ensure_no_maintenance(db, hosts)
    checks = await check_all(db, obj, hosts)
    refuse_blocks(checks)
    require_risks_acknowledged(checks, acknowledged_risks)
    if acknowledged_risks:
        await audit_service.persist(kind=adapter.kind, action="risks_acknowledged", status="accepted", entity_id=str(obj.id), entity_name=adapter.name(obj),
                                    details={"codes": sorted(set(acknowledged_risks))[:50], "hosts": sorted(h.name for h in hosts)})
    ctx = audit_service.context.get()
    if comment and ctx is not None:
        ctx["comment"] = comment
    names = {h.name for h in effective_hosts(obj) if h.enabled}
    out = []
    audit_service.planning_starts(db)
    try:
        for host in hosts:
            fresh = await check_host(db, adapter, obj, host, target_names=names)           # right before the write: a firewall that changed since is seen
            refuse_blocks([fresh])
            out.append(await _write_to_host(db, adapter, obj, host, fresh))
        await audit_service.planned_written(db)
        await db.commit()
    finally:
        audit_service.planning_ends(db)
    return [d for d in out if d is not None]


# ── Confirming ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def verify_before_confirm(db: AsyncSession, adapter: Adapter, obj, dep) -> list[str]:
    """Read the firewall again BEFORE the change becomes final. Returns the reasons it must not (empty: fine). The call itself proves that the management way works."""
    host = await db.get(OpnsenseHost, dep.host_id)
    try:
        live = await fw_account_live.read(host)
    except OpnsenseAPIError:
        return ["unreadable"]
    reasons = []
    before = dep.guard_before or {}
    if live.mgmt.name is None:
        reasons.append("management_unidentified")
    else:
        for name, rights in (before.get("mgmt_rights") or {}).items():
            now = guard.effective(live.state, name)
            if name not in live.state.accounts or guard.lost(rights, now):
                reasons.append("management_rights")
                break
    if before.get("humans") and not guard.human_admins(live.state, live.mgmt):
        reasons.append("last_admin")
    row = adapter.find(live, adapter.name(obj))
    if dep.ensure == "absent":
        if row is not None:
            reasons.append("still_there")
    elif row is None:
        reasons.append("missing")
    elif dep.last_payload:
        live_payload = adapter.live_payload(row, live)
        wanted = {k: v for k, v in dep.last_payload.items() if k in ("disabled", "expires", "priv", "group_memberships", "authorizedkeys", "shell", "source_networks")}
        if _diff(live_payload, wanted):
            reasons.append("differs")
    return reasons


async def confirm(db: AsyncSession, obj, host_ids: list | None = None) -> list:
    """Make the pending changes final. Each is verified against a fresh reading first; one that fails stays open (the sweeper takes it back) and the call
    answers 409 ``ACCOUNTS_CONFIRM_CHECK_FAILED``."""
    adapter = adapter_of(obj)
    dep_model = adapter.dep_model
    rows = list((await db.execute(select(dep_model).where(getattr(dep_model, adapter.fk) == obj.id, dep_model.status == "pending",
                                                          dep_model.revert_deadline > _now()))).scalars().all())
    failed: dict[str, list[str]] = {}
    for dep in rows:
        reasons = await verify_before_confirm(db, adapter, obj, dep)
        if reasons:
            failed[(await db.get(OpnsenseHost, dep.host_id)).name] = reasons
    if failed:
        raise api_error(409, ErrorCode.ACCOUNTS_CONFIRM_CHECK_FAILED, hosts=sorted(failed), reasons=failed)
    for dep in rows:
        if dep.ensure == "absent":
            await db.delete(dep)                      # the account is gone from the firewall: nothing left to track
        else:
            dep.status, dep.revert_deadline = "success", None
            dep.drift_fields, dep.drift_checked_at = None, _now()
    await db.commit()
    return rows


# ── Taking back ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def sweep_expired(db: AsyncSession, adapter: Adapter) -> list:
    from app.services.policy_service import policy_lock
    await policy_lock(db)
    model = adapter.dep_model
    expired = list((await db.execute(select(model).where(model.status.in_(("pending", "error")), model.revert_deadline <= _now()))).scalars().all())
    for dep in expired:
        await _revert(adapter, db, dep)
    await db.commit()
    return expired


async def sweep_expired_fw_account_deployments(db: AsyncSession) -> list:
    return await sweep_expired(db, ACCOUNT)


async def sweep_expired_fw_group_deployments(db: AsyncSession) -> list:
    return await sweep_expired(db, GROUP)


async def _revert(adapter: Adapter, db: AsyncSession, dep) -> bool:
    return await (revert_account_deployment if adapter is ACCOUNT else revert_group_deployment)(db, dep)


async def _revert_impl(adapter: Adapter, db: AsyncSession, dep) -> bool:
    host = await db.get(OpnsenseHost, dep.host_id)
    if host is None:
        await db.delete(dep)
        return True
    try:
        listing = await (opnsense_client.search_fw_users(host) if adapter is ACCOUNT else opnsense_client.search_fw_groups(host))
        name = (dep.previous_payload or dep.last_payload or {}).get("name")
        row = next((r for r in listing if not r.get("malformed") and r.get("name") == name), None)
        uuid_ = row["uuid"] if row else None
        if dep.ensure == "absent":
            # the delete is taken back: the account/group is made again from what was there (an account WITHOUT its password, keys and OTP)
            if dep.previous_payload:
                if uuid_ is None:
                    created = await adapter.add(host, dep.previous_payload)
                    dep_uuid = created.get("uuid") if isinstance(created, dict) else None
                    setattr(dep, adapter.uuid_attr, dep_uuid)
                else:
                    await adapter.set(host, uuid_, dep.previous_payload)
                    setattr(dep, adapter.uuid_attr, uuid_)
                dep.last_payload = dep.previous_payload
                dep.ensure, dep.status, dep.message, dep.revert_deadline = "present", "reverted", None, None
                if adapter.secret_state:
                    dep.password_state, dep.otp_state = PASSWORD_RESET, "none"
            else:
                await db.delete(dep)
        elif dep.previous_payload is None:
            if uuid_:
                await adapter.delete(host, uuid_)
            await db.delete(dep)
        elif uuid_ is None:
            setattr(dep, adapter.uuid_attr, None)
            dep.last_payload, dep.status, dep.message, dep.revert_deadline = dep.previous_payload, "reverted", None, None
        else:
            await adapter.set(host, uuid_, dep.previous_payload)
            setattr(dep, adapter.uuid_attr, uuid_)
            dep.last_payload, dep.status, dep.message, dep.revert_deadline = dep.previous_payload, "reverted", None, None
        return True
    except OpnsenseAPIError as exc:
        dep.status, dep.message, dep.revert_deadline = "revert_failed", str(exc)[:480], None
        return False


@tracked_rollback("fw_account")
async def revert_account_deployment(db: AsyncSession, deployment) -> bool:
    return await _revert_impl(ACCOUNT, db, deployment)


@tracked_rollback("fw_group")
async def revert_group_deployment(db: AsyncSession, deployment) -> bool:
    return await _revert_impl(GROUP, db, deployment)


async def revert_deployment(db: AsyncSession, deployment) -> bool:
    return await (revert_account_deployment if isinstance(deployment, FwAccountDeployment) else revert_group_deployment)(db, deployment)


# ── Taking an account off one firewall (a former target, "remove") ─────────────────────────────────────────────────────────────────

async def remove_from_host(db: AsyncSession, obj, host: OpnsenseHost, *, acknowledged_risks: list[str] | None = None):
    """Delete the account/group on ONE firewall as a change with a confirmation window (the guard decides like for any delete)."""
    from app.services.host_maintenance_service import ensure_no_maintenance
    adapter = adapter_of(obj)
    await ensure_no_maintenance(db, [host])

    class _Absent:                           # the object as it is, but meant to be gone: the guard and the write read ``ensure``
        def __getattr__(self, item):
            return "absent" if item == "ensure" else getattr(obj, item)

    proxy = _Absent()
    check = await check_host(db, adapter, proxy, host, target_names={host.name})
    refuse_blocks([check])
    require_risks_acknowledged([check], acknowledged_risks)
    dep = await _write_to_host(db, adapter, proxy, host, check)
    await db.commit()
    return dep


# ── Letting go (the firewall stays as it is) ────────────────────────────────────────────────────────────────────────────────────────

async def release_host(db: AsyncSession, obj, host_id) -> bool:
    dep = next((d for d in obj.deployments if d.host_id == host_id), None)
    if dep is None or dep.status in svc.OPEN:
        return False
    await db.delete(dep)
    await db.commit()
    return True


# ── The three actions on one account that carry no secret (S8) ───────────────────────────────────────────────────────────────────

async def _action_checks(db: AsyncSession, account: FwAccount, host_ids: list, op_for: Callable[[Live], list]) -> tuple[list, list[OpnsenseHost]]:
    by_host = {d.host_id: d for d in account.deployments}
    hosts = []
    for host_id in host_ids:
        dep = by_host.get(host_id)
        if dep is None or dep.status in svc.OPEN or not dep.opnsense_fw_account_uuid:
            raise api_error(409, ErrorCode.ACCOUNTS_NOT_DEPLOYED)
        hosts.append(dep.host)
    out = []
    for host in hosts:
        live = await fw_account_live.read(host)
        findings = guard.evaluate(live.state, op_for(live), live.mgmt, host=host.name)
        out.append((host, live, findings))
    return out, hosts


async def scramble_password(db: AsyncSession, account: FwAccount, host_ids: list, acknowledged: list[str] | None) -> list[str]:
    """Give the account a random password nobody knows on these firewalls (offboarding; an account that only works with a key). Not undoable."""
    from app.services.host_maintenance_service import ensure_no_maintenance
    checked, hosts = await _action_checks(db, account, host_ids, lambda live: [guard.SecretAction(account.username, "scramble")])
    await ensure_no_maintenance(db, hosts)
    for host, _live, findings in checked:
        refuse_blocks([HostCheck(host, findings=findings)])
    done = []
    for host, live, _findings in checked:
        row = live.user(account.username)
        if row is None:
            raise api_error(409, ErrorCode.ACCOUNTS_NOT_DEPLOYED)
        await opnsense_client.scramble_fw_user_password(host, row["uuid"], account.username)
        dep = next(d for d in account.deployments if d.host_id == host.id)
        dep.password_state, dep.password_set_at, dep.password_set_by = "scrambled", _now(), None
        await audit_service.persist(kind="fw_account", action="password_scrambled", status="ok", entity_id=str(account.id), entity_name=account.username,
                                    host_id=str(host.id), host_name=host.name, details={})
        done.append(host.name)
    await db.commit()
    return done


async def remove_otp(db: AsyncSession, account: FwAccount, host_ids: list) -> list[str]:
    """Remove the OTP seed of the account on these firewalls. Not undoable (the seed cannot be written back; a new one is B-2b)."""
    from app.services.host_maintenance_service import ensure_no_maintenance
    checked, hosts = await _action_checks(db, account, host_ids, lambda live: [guard.SecretAction(account.username, "otp_remove")])
    await ensure_no_maintenance(db, hosts)
    for host, _live, findings in checked:
        refuse_blocks([HostCheck(host, findings=findings)])
    done = []
    for host, live, _findings in checked:
        row = live.user(account.username)
        if row is None:
            raise api_error(409, ErrorCode.ACCOUNTS_NOT_DEPLOYED)
        await opnsense_client.clear_fw_user_otp(host, row["uuid"], account.username)
        dep = next(d for d in account.deployments if d.host_id == host.id)
        dep.otp_state, dep.otp_set_at = "none", _now()
        await audit_service.persist(kind="fw_account", action="otp_removed", status="ok", entity_id=str(account.id), entity_name=account.username,
                                    host_id=str(host.id), host_name=host.name, details={})
        done.append(host.name)
    await db.commit()
    return done


async def revoke_api_key(db: AsyncSession, account: FwAccount, host: OpnsenseHost, key_ref: str) -> str:
    """Revoke one API key of the account. The key OPNexus itself uses on this firewall is refused (``accounts_mgmt_key_revoke``). Not undoable. Returns the hint."""
    from app.services.host_maintenance_service import ensure_no_maintenance
    dep = next((d for d in account.deployments if d.host_id == host.id), None)
    if dep is None or dep.status in svc.OPEN:
        raise api_error(409, ErrorCode.ACCOUNTS_NOT_DEPLOYED)
    await ensure_no_maintenance(db, [host])
    live = await fw_account_live.read(host)
    row = next((k for k in (live.api_keys or []) if k["username"] == account.username and wire.key_ref(host.id, account.username, k["id"]) == key_ref), None)
    if row is None:
        raise api_error(404, ErrorCode.ACCOUNTS_KEY_NOT_FOUND)
    key_id = row["id"]
    refuse_blocks([HostCheck(host, findings=guard.evaluate(live.state, [guard.KeyRevoke(account.username, key_id)], live.mgmt, host=host.name))])
    await opnsense_client.del_fw_api_key(host, key_id)
    await audit_service.persist(kind="fw_account", action="api_key_revoked", status="ok", entity_id=str(account.id), entity_name=account.username,
                                host_id=str(host.id), host_name=host.name, details={"key_hint": row["key_hint"]})
    await db.commit()
    return row["key_hint"]
