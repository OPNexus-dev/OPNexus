"""Firewall accounts as central objects (1.47, B-2a): the users ON the firewalls (``auth/user``), not the accounts of OPNexus (``/api/users``).

The identity of an account across firewalls is its NAME. Everything that writes goes through ``fw_account_deploy_service`` (guard on every target before the first
write, confirmation window, way back). The answers carry no secret: a password, a hash, an OTP seed or an API key is neither read in nor given out - only facts about
them (password set / scrambled, second factor set, number of keys). Reading needs ``hosts.accounts`` (personal data, audited without content), changing a draft
``accounts.write``, everything that changes a firewall ``accounts.deploy`` (administrators)."""
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Body, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.fw_account import FwAccount, FwAccountRevision
from app.models.host import OpnsenseHost
from app.routers import fw_account_routes as shared
from app.schemas.fw_account import (FwAccountCreate, FwAccountEdit, FwAccountRead, FwAdopt, FwAdoptAll, FwDeploy, FwHostsAction, FwKeyRevoke, FwRemove, FwSecretTicketRequest)
from app.models.user import AdminUser
from app.routers.auth import current_user
from app.services import (approval_gate, audit_service, fw_account_secret_service as secrets_service, fw_account_adopt_service as adopt, fw_account_deploy_service as engine, fw_account_fleet_service as fleet_service,
                          fw_account_live, fw_account_service as svc, fw_account_store as store, fw_account_wire as wire)
from app.services import approval_registry as registry
from app.services.opnsense_client import OpnsenseAPIError
from app.services.policy_service import ensure_editable, policy_lock

router = APIRouter(prefix="/fw-accounts", tags=["fw-accounts"])
host_router = APIRouter(prefix="/hosts", tags=["fw-accounts"])


async def _host(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    host = await db.get(OpnsenseHost, host_id)
    if host is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return host


PERSONAL = registry.PERSONAL_FIELDS          # free text about a person: the e-mail address and the note of an account


def may_see_personal(request: Request) -> bool:
    """A role that may only READ firewall accounts (``hosts.accounts``, e.g. read_only) sees who they are (name, rights), not the e-mail address or the note of the
    people behind them: those need ``accounts.write`` (live test E, finding 5). The answers carry ``personal_hidden`` then."""
    return permissions.has(request, "accounts.write")


def _hide(values: dict) -> dict:
    return {**values, **{k: "" for k in PERSONAL if k in values}, "personal_hidden": True}


def _fw_error(host: OpnsenseHost, exc: OpnsenseAPIError):
    return api_error(502, ErrorCode.ACCOUNTS_HOST_UNREADABLE, host=host.name)


# ── The list and the central objects ─────────────────────────────────────────────────────────────────────────────────────────────

@router.get("", response_model=list[FwAccountRead])
async def list_accounts(request: Request, db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(FwAccount).options(*store.account_options()).order_by(func.lower(FwAccount.username)))).scalars().unique().all()
    await audit_service.persist(kind="fw_account", action="list.view", status="ok", details={"rows": len(rows)})
    reads = [store.account_to_read(a) for a in rows]
    return reads if may_see_personal(request) else [_hide(r if isinstance(r, dict) else r.model_dump()) for r in reads]


@router.post("", response_model=FwAccountRead, status_code=201)
async def create_account(payload: FwAccountCreate, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    fields = svc.check_account_input(payload)
    if await store.name_taken(db, FwAccount, FwAccount.username, payload.username):
        raise api_error(409, ErrorCode.ACCOUNTS_NAME_EXISTS)
    hosts, device_groups = await store.resolve_targets(db, payload)
    member_of = await store.resolve_groups(db, payload.group_ids)
    account = FwAccount(**fields, targets=hosts, groups=device_groups, member_of=member_of)
    db.add(account)
    await db.flush()
    svc.account_revision(db, account, "created")
    await db.commit()
    return store.account_to_read(await store.load_account(db, account.id))


# The fixed paths come before ``/{account_id}`` (a path parameter would take the word for an id and answer 422).

@router.get("/fleet")
async def fleet(db: AsyncSession = Depends(get_db)):
    """Every firewall's accounts side by side. Reads the firewalls (read only), writes nothing; recorded without content."""
    return await fleet_service.fleet(db)


@router.get("/unmanaged")
async def unmanaged(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """What the firewall has and OPNexus does not track: users and groups, with the reasons for the ones that cannot be taken over."""
    host = await _host(db, host_id)
    try:
        return await adopt.list_unmanaged(db, host)
    except OpnsenseAPIError as exc:
        raise _fw_error(host, exc) from exc


@router.post("/adopt", status_code=201)
async def adopt_one(payload: FwAdopt, db: AsyncSession = Depends(get_db)):
    """Take over one user or group (``kind``, ``name``): a central object (or a link to the one of that name). Writes nothing to the firewall."""
    await policy_lock(db)
    host = await _host(db, payload.host_id)
    try:
        obj, linked = await adopt.adopt_one(db, host, payload.kind, payload.name)
    except adopt.NotFoundOnHost as exc:
        raise api_error(404, ErrorCode.ADOPT_OBJECT_NOT_FOUND) from exc
    except adopt.NotAdoptable as exc:
        raise api_error(409, ErrorCode.OBJECT_NOT_ADOPTABLE, reasons=", ".join(exc.reasons)) from exc
    except adopt.AlreadyManaged as exc:
        raise api_error(409, ErrorCode.ADOPT_ALREADY_MANAGED, name=exc.name) from exc
    except OpnsenseAPIError as exc:
        raise _fw_error(host, exc) from exc
    return {"id": str(obj.id), "kind": payload.kind, "linked": linked}


@router.post("/adopt-all")
async def adopt_all(payload: FwAdoptAll, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    host = await _host(db, payload.host_id)
    try:
        return await adopt.adopt_all(db, host)
    except OpnsenseAPIError as exc:
        raise _fw_error(host, exc) from exc


@router.get("/{account_id}", response_model=FwAccountRead)
async def get_account(account_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    read = store.account_to_read(await store.load_account(db, account_id))
    return read if may_see_personal(request) else _hide(read if isinstance(read, dict) else read.model_dump())


@router.put("/{account_id}", response_model=FwAccountRead)
async def edit_account(account_id: uuid.UUID, payload: FwAccountEdit, db: AsyncSession = Depends(get_db)):
    account = await store.load_account(db, account_id)
    ensure_editable(account)
    if account.updated_at != payload.expected_updated_at:
        raise api_error(409, ErrorCode.EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87)
    fields = svc.check_account_input(payload)
    if fields["username"] != account.username and account.deployments:
        raise api_error(422, ErrorCode.ACCOUNTS_INPUT_INVALID, field="username")       # the name is the identity on the firewalls: a rename would orphan them
    if await store.name_taken(db, FwAccount, FwAccount.username, payload.username, account.id):
        raise api_error(409, ErrorCode.ACCOUNTS_NAME_EXISTS)
    hosts, device_groups = await store.resolve_targets(db, payload)
    member_of = await store.resolve_groups(db, payload.group_ids)
    if not await db.scalar(select(FwAccountRevision.id).where(FwAccountRevision.account_id == account.id).limit(1)):
        svc.account_revision(db, account, "before first edit")
    for name, value in fields.items():
        setattr(account, name, value)
    account.targets, account.groups, account.member_of = hosts, device_groups, member_of
    account.needs_review = account.needs_review and account.adopted_from_host_id is not None
    account.updated_at = datetime.now(timezone.utc)
    svc.account_revision(db, account, "draft saved")
    await db.commit()
    return store.account_to_read(await store.load_account(db, account.id))


@router.delete("/{account_id}", status_code=204)
async def delete_account(account_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Deletes the DRAFT. An account that is still on a firewall is taken off it first (``ensure`` absent, then a rollout with confirmation window)."""
    account = await store.load_account(db, account_id)
    if account.deployments:
        raise api_error(409, ErrorCode.ACCOUNTS_STILL_DEPLOYED, count=len(account.deployments))
    await db.delete(account)
    await db.commit()


@router.get("/{account_id}/preview")
async def preview_account(account_id: uuid.UUID, host_ids: list[uuid.UUID] | None = Query(default=None), db: AsyncSession = Depends(get_db)):
    return svc.preview(await store.load_account(db, account_id), host_ids)


@router.get("/{account_id}/revisions")
async def list_revisions(account_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    await store.load_account(db, account_id)
    rows = (await db.scalars(select(FwAccountRevision).where(FwAccountRevision.account_id == account_id)
                             .order_by(FwAccountRevision.created_at.desc(), FwAccountRevision.id))).all()
    show = may_see_personal(request)
    return [{"id": r.id, "created_at": r.created_at, "note": r.note, "snapshot": r.snapshot if show or not isinstance(r.snapshot, dict) else _hide(r.snapshot)} for r in rows]


@router.get("/{account_id}/target-check")
async def target_check(account_id: uuid.UUID, host_ids: list[uuid.UUID] | None = Query(default=None), db: AsyncSession = Depends(get_db)):
    """Read only, before the click: per firewall what the guard says (blocks, risks, warnings), what would change and who can still sign in afterwards."""
    account = await store.load_account(db, account_id)
    return await shared.target_check(db, account, host_ids)


# ── Rolling out ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@router.post("/{account_id}/deploy", response_model=FwAccountRead)
async def deploy(account_id: uuid.UUID, body: FwDeploy = Body(default_factory=FwDeploy), db: AsyncSession = Depends(get_db)):
    account = await store.load_account(db, account_id)
    await approval_gate.enforce("fw_accounts.deploy", db, account, payload=body)
    await shared.deploy_accounts(db, account, body)
    return store.account_to_read(await store.load_account(db, account_id))


@router.post("/{account_id}/confirm", response_model=FwAccountRead)
async def confirm(account_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    account = await store.load_account(db, account_id)
    await engine.confirm(db, account)
    return store.account_to_read(await store.load_account(db, account_id))


@router.post("/{account_id}/deployments/{host_id}/remove", status_code=204)
async def remove_previous_target(account_id: uuid.UUID, host_id: uuid.UUID, body: FwRemove, db: AsyncSession = Depends(get_db)):
    account = await store.load_account(db, account_id)
    host = next((d.host for d in account.deployments if d.host_id == host_id), None)
    if host is None:
        raise api_error(404, ErrorCode.DEPLOYMENT_NICHT_GEFUNDEN)
    await approval_gate.enforce("fw_accounts.remove", db, account, host=host)
    await shared.undeploy_from_host(db, account, host, body)


@router.post("/{account_id}/deployments/{host_id}/retry-rollback", status_code=204)
async def retry_rollback(account_id: uuid.UUID, host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    account = await store.load_account(db, account_id)
    await shared.retry_rollback(db, account, host_id)


@router.post("/{account_id}/deployments/{host_id}/release", status_code=204)
async def release(account_id: uuid.UUID, host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Let go of a firewall: the account stays there as it is, OPNexus stops tracking it on that firewall. Only without an open change."""
    account = await store.load_account(db, account_id)
    if not await engine.release_host(db, account, host_id):
        raise api_error(409, ErrorCode.OFFENES_DEPLOYMENT_ZUERST_KLAEREN)


# ── Actions that carry no secret (offboarding) ──────────────────────────────────────────────────────────────────────────────────────

def _hosts_of(account: FwAccount, body: FwHostsAction) -> None:
    known = {d.host_id for d in account.deployments}
    if any(h not in known for h in body.host_ids) or len(set(body.host_ids)) != len(body.host_ids):
        raise api_error(409, ErrorCode.ACCOUNTS_NOT_DEPLOYED)


@router.post("/{account_id}/scramble-password")
async def scramble_password(account_id: uuid.UUID, body: FwHostsAction, db: AsyncSession = Depends(get_db)):
    """Gives the account a random password nobody knows on these firewalls (offboarding). Not undoable. No password goes through OPNexus."""
    account = await store.load_account(db, account_id)
    _hosts_of(account, body)
    await secrets_service.refuse_receivers(db, account, body.host_ids, "scramble")      # before the four-eyes question: nobody is asked to allow what would be refused (R1-2)
    await approval_gate.enforce("fw_accounts.scramble", db, account, payload=body)
    try:
        return {"hosts": await engine.scramble_password(db, account, list(body.host_ids), body.acknowledged_risks)}
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host="") from exc


@router.post("/{account_id}/otp/remove")
async def remove_otp(account_id: uuid.UUID, body: FwHostsAction, db: AsyncSession = Depends(get_db)):
    """Removes the second factor of the account on these firewalls (lost device). Not undoable; a new one is set up by the person (or, later, by OPNexus)."""
    account = await store.load_account(db, account_id)
    _hosts_of(account, body)
    await secrets_service.refuse_receivers(db, account, body.host_ids, "otp_remove")
    await approval_gate.enforce("fw_accounts.otp_remove", db, account, payload=body)
    try:
        return {"hosts": await engine.remove_otp(db, account, list(body.host_ids))}
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host="") from exc


@router.get("/{account_id}/hosts/{host_id}/api-keys")
async def api_keys(account_id: uuid.UUID, host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """The API keys of the account on one firewall: last six characters of each key, created, description, whether OPNexus works with it. Never a key or a secret."""
    account = await store.load_account(db, account_id)
    host = await _host(db, host_id)
    if not any(d.host_id == host.id for d in account.deployments):
        raise api_error(409, ErrorCode.ACCOUNTS_NOT_DEPLOYED)
    try:
        live = await fw_account_live.read(host)
    except OpnsenseAPIError as exc:
        raise _fw_error(host, exc) from exc
    rows = [{**{k: v for k, v in key.items() if k not in ("username", "id")}, "ref": wire.key_ref(host.id, account.username, key["id"])}
            for key in (live.api_keys or []) if key["username"] == account.username]
    await fw_account_live.audit_view("api_keys.view", host, len(rows))
    return {"keys": rows, "readable": live.api_keys is not None}


@router.post("/{account_id}/hosts/{host_id}/api-keys/revoke")
async def revoke_api_key(account_id: uuid.UUID, host_id: uuid.UUID, body: FwKeyRevoke, db: AsyncSession = Depends(get_db)):
    """Revokes one API key. The key OPNexus works with on this firewall is refused by the guard. Not undoable."""
    account = await store.load_account(db, account_id)
    host = await _host(db, host_id)
    await secrets_service.refuse_receivers(db, account, [host.id], "key_revoke")
    await approval_gate.enforce("fw_accounts.key_revoke", db, account, host=host, payload=body)
    try:
        return {"key_hint": await engine.revoke_api_key(db, account, host, body.key_ref)}
    except OpnsenseAPIError as exc:
        raise _fw_error(host, exc) from exc


# ── The ticket of a secret action (B-2c) ────────────────────────────────────────────────────────────────────────────────────────

def _ticket_view(ticket) -> dict:
    return {"id": str(ticket.id), "action": ticket.action, "host_ids": list(ticket.host_ids or []), "created_at": ticket.created_at, "expires_at": ticket.expires_at}


@router.post("/{account_id}/secret-tickets", status_code=201)
async def secret_ticket(account_id: uuid.UUID, body: FwSecretTicketRequest, user: AdminUser = Depends(current_user), db: AsyncSession = Depends(get_db)):
    """The permission of ONE person to run ONE secret action (a password, an OTP seed, an API key) of this account on these firewalls, for an hour, once. Under the
    four-eyes duty this is what an approver approves: the ticket belongs to the person who ASKED (also when the approver runs this call), and it holds no secret."""
    account = await store.load_account(db, account_id)
    _hosts_of(account, body)
    await secrets_service.refuse_receivers(db, account, body.host_ids, body.action)      # nobody is asked to allow what would be refused (a firewall that only receives its accounts)
    await approval_gate.enforce("fw_accounts.secret_ticket", db, account, payload=body)
    ctx = audit_service.context.get() or {}
    # A ticket exists only as the result of a VERIFIED approval: the gate put it into the context. Without one (the duty is off, the caller is freed) nobody needs a ticket and
    # a row that nobody approved must not exist. With a claim but no requester behind it the ticket has no rightful owner: never the caller or the approver by default.
    approval = (ctx.get("approval") or {}).get("id")
    if not approval:
        raise api_error(409, ErrorCode.ACCOUNTS_SECRET_TICKET_NOT_NEEDED)
    try:
        owner_id = uuid.UUID(str(ctx.get("approval_requester_id")))
    except ValueError:
        raise api_error(409, ErrorCode.ACCOUNTS_SECRET_TICKET_REQUESTER_UNKNOWN) from None
    ticket = await secrets_service.create_ticket(db, account, body.action, [str(h) for h in body.host_ids], owner_id=owner_id, approval_id=uuid.UUID(approval))
    return _ticket_view(ticket)


@router.get("/{account_id}/secret-tickets")
async def list_secret_tickets(account_id: uuid.UUID, user: AdminUser = Depends(current_user), db: AsyncSession = Depends(get_db)):
    """The open tickets of the caller for this account (nobody else's)."""
    account = await store.load_account(db, account_id)
    return [_ticket_view(t) for t in await secrets_service.open_tickets(db, user, account)]


# ── A firewall's own accounts, live ──────────────────────────────────────────────────────────────────────────────────────────────

@host_router.get("/{host_id}/accounts/live")
async def live_accounts(host_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    """The users and groups of one firewall as it has them now, reduced (no password, hash, key or seed). Read only; recorded without content."""
    host = await _host(db, host_id)
    try:
        live = await fw_account_live.read(host)
    except OpnsenseAPIError as exc:
        if fw_account_live.is_forbidden(exc) or fw_account_live.is_unsupported(exc):
            raise api_error(409, ErrorCode.ACCOUNTS_HOST_UNREADABLE, host=host.name, reason="forbidden" if fw_account_live.is_forbidden(exc) else "unsupported") from exc
        raise _fw_error(host, exc) from exc
    await fw_account_live.audit_view("live.view", host, len(live.users) + len(live.groups))
    show = may_see_personal(request)
    users = [{**{k: ("" if k in PERSONAL and not show else v) for k, v in u.items() if k not in ("authorizedkeys", "uid")}, "ssh_keys": len(u.get("authorizedkeys") or []),
              "full_access": not u.get("malformed") and engine.guard.full_access(live.state, u["name"]),
              "management": u.get("name") in live.mgmt.names} for u in live.users]
    groups = [{k: v for k, v in g.items() if k not in ("member",)} | {"members": len(g.get("member") or [])} for g in live.groups]
    return {"users": users, "groups": groups, "management_account": live.mgmt.name, "api_keys_readable": live.api_keys is not None,
            "personal_hidden": not show}


@host_router.get("/{host_id}/accounts/privileges")
async def live_privileges(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """The catalogue of rights of the firewall (id, name, authority): for the picker of the rights of an account or a group."""
    host = await _host(db, host_id)
    try:
        live = await fw_account_live.read(host)
    except OpnsenseAPIError as exc:
        raise _fw_error(host, exc) from exc
    return {"privileges": live.privileges}
