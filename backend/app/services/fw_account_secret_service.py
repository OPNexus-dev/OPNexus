"""The actions on a firewall account that carry a SECRET (1.47, B-2b) and the tickets of the four-eyes duty for them (B-2c).

* **Set a password**: the person types it (or the browser makes one) once; it is checked, sent to the chosen firewalls and gone. OPNexus makes none, returns none.
* **Set up a second factor (OTP)**: OPNexus makes ONE seed for all chosen firewalls, writes it and answers once with the seed and the ``otpauth://`` URI.
* **Create an API key**: the firewall answers key and secret once; they go to the person once and are kept nowhere.

What never happens: the value in a log line, in the audit trail, in a payload or a deployment row, in a message of an error, in a database column, in a stored approval.
The values are arguments of these functions and of ``opnsense_client`` and nothing else; ``known_secrets`` takes them out of every text a firewall's refusal may echo.
The audit trail records WHO did it on WHICH firewall and WHEN - for a key the last six characters of the (public) key, never a length, a hash or the secret.

**Preconditions** (all checked before the first firewall is touched; a block is never acknowledged away): the account is rolled out and settled on every chosen firewall,
the connection to it checks the certificate (a secret never travels over a link that could be listened to), the guard has nothing against it, and a firewall that only
receives its accounts by the HA sync is not written (a password or key made there would be replaced by the next sync; an API key is made on the sender).

**The four-eyes duty**: a secret action is not a call an approver can run later (its answer would go to the approver, or the secret would have to be stored). A person who
may not roll out freely asks for a TICKET (``fw_accounts.secret_ticket``, a normal request); the approver approves, the ticket belongs to the person who asked, is valid for
an hour and is used up by the first action that fits it (``fw_secret_tickets`` holds no secret)."""
from __future__ import annotations

import ssl
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.fw_account import FwAccount, FwSecretTicket
from app.models.host import OpnsenseHost
from app.models.user import AdminUser, Session
from app.services import approval_gate, audit_service, auth_service, fw_account_guard as guard, fw_account_live, fw_account_service as svc, fw_account_wire as wire
from app.services import ha_sync_service, opnsense_client, tls_pin_service
from app.services.fw_account_deploy_service import HostCheck, _find, refuse_blocks, require_risks_acknowledged
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError

ACTIONS = ("password", "otp", "api_key")
TICKET_MINUTES = 60
OIDC_REAUTH_MINUTES = 10                 # a person who signs in by single sign-on has no local password: a sign-in this recent counts as asking again
AUDIT_ACTION = {"password": "password_set", "otp": "otp_set", "api_key": "api_key_created"}
SENDER_ONLY = ("api_key", "key_revoke")      # actions on a key: done on the sender only (a key made or revoked on a receiver is undone by the next sync); the others also pass when the sender is written with it
GATE_KEY = "fw_accounts.secret_ticket"
BUDGET = "fw_account_secret"


def _mark_refused() -> None:
    """The call is turned away by a rule (a missing permission, a firewall that only receives its accounts), not rejected by a person: the audit entry of the request says "refused"."""
    ctx = audit_service.context.get()
    if ctx is not None:
        ctx["refused_by_rule"] = True


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── Asking the person again ───────────────────────────────────────────────────────────────────────────────────────────────────────

async def reauth(db: AsyncSession, user: AdminUser, current_password: str, session_token: str) -> None:
    """The person's own OPNexus password once more (the same budget and lock-out as the other security steps): a stolen session must not be enough to set the password of a
    firewall administrator. An account of single sign-on has no local password: its sign-in must be at most ``OIDC_REAUTH_MINUTES`` old, else it signs in again."""
    from app.routers.auth import _account_failure, _account_success, _check_account_budget
    _check_account_budget(user, BUDGET)
    if user.auth_source != "local":
        session = await db.scalar(select(Session).where(Session.token_hash == auth_service._hash_token(session_token))) if session_token else None
        if session is None or session.created_at < _now() - timedelta(minutes=OIDC_REAUTH_MINUTES):
            raise api_error(401, ErrorCode.ACCOUNTS_REAUTH_REQUIRED)
        return
    if not current_password or not await auth_service.verify_password_async(user.password_hash, current_password):
        _account_failure(user, BUDGET)
        raise api_error(401, ErrorCode.AKTUELLES_PASSWORT_IST_FALSCH)
    _account_success(user, BUDGET)


# ── The ticket (B-2c) ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _is_free(db: AsyncSession, account: FwAccount, host_ids: list[str]) -> bool:
    """May this caller roll the account out to these firewalls without an approval (the duty is off, the area is exempt, no firewall needs one, or the caller is an approver
    the settings free)? Then a secret action needs no ticket."""
    return await approval_gate.ensure_free_to_deploy(GATE_KEY, db, account, payload={"host_ids": host_ids})


async def refuse_receivers(db: AsyncSession, account: FwAccount, host_ids: list, action: str) -> None:
    """A firewall that only RECEIVES its accounts by the HA sync is written by the sync of its source: a password or seed set there is undone by the next sync, an API key
    is made on the sender. Refused with its own reason (U1) and BEFORE anybody is asked for a ticket or an approval, so a second person is never asked to allow what is then refused.
    ``action`` is one of the three secret actions or ``scramble`` (a random password), ``otp_remove`` and ``key_revoke`` (the three that carry no secret but are undone the same way). Only
    reads the HA settings (never opens a connection to a firewall whose certificate is not checked); what cannot be told here is left to ``_prepare``."""
    wanted = {str(h) for h in host_ids}
    hosts = [d.host for d in account.deployments if str(d.host_id) in wanted and d.host is not None and d.host.cluster_name]
    names = {h.name for h in hosts}
    for host in hosts:
        if not _tls_checked(host):
            continue
        sync = await ha_sync_service.sync_role(db, host, ha_sync_service.USERS)
        if sync.role == "receiver" and (action in SENDER_ONLY or sync.source_host not in names):
            _mark_refused()
            raise api_error(409, ErrorCode.ACCOUNTS_SECRET_ON_RECEIVER, host=host.name, source=sync.source_host, action=action)


async def find_ticket(db: AsyncSession, user: AdminUser, account: FwAccount, action: str, host_ids: list[str]) -> FwSecretTicket | None:
    """The open ticket of this person that covers exactly this action on these firewalls (locked for the use); None when the duty does not ask for one. Raises
    ACCOUNTS_SECRET_NEEDS_TICKET when it does and there is none."""
    if await _is_free(db, account, host_ids):
        return None
    rows = (await db.scalars(select(FwSecretTicket).where(
        FwSecretTicket.owner_id == user.id, FwSecretTicket.account_id == account.id, FwSecretTicket.action == action,
        FwSecretTicket.approval_id.is_not(None),                    # a ticket exists only from a verified approval: a row without one is never accepted
        FwSecretTicket.used_at.is_(None), FwSecretTicket.expires_at > _now()).order_by(FwSecretTicket.created_at).with_for_update())).all()
    for ticket in rows:
        if set(host_ids) <= {str(h) for h in ticket.host_ids or []}:
            return ticket
    _mark_refused()
    raise api_error(409, ErrorCode.ACCOUNTS_SECRET_NEEDS_TICKET, action=action)


async def _use(db: AsyncSession, ticket: FwSecretTicket | None) -> None:
    """Used up BEFORE the first firewall is written: a ticket is one attempt, also when the attempt ends half way."""
    if ticket is not None:
        ticket.used_at = _now()
        await db.commit()


async def _give_back(db: AsyncSession, ticket_id: uuid.UUID | None) -> None:
    """Nothing was written at all (every firewall refused): the person may try again with the same ticket."""
    if ticket_id is None:
        return
    ticket = await db.get(FwSecretTicket, ticket_id)
    if ticket is not None and ticket.used_at is not None and ticket.expires_at > _now():
        ticket.used_at = None
        await db.commit()


async def create_ticket(db: AsyncSession, account: FwAccount, action: str, host_ids: list[str], *, owner_id: uuid.UUID, approval_id: uuid.UUID | None) -> FwSecretTicket:
    await db.execute(delete(FwSecretTicket).where(FwSecretTicket.expires_at < _now() - timedelta(days=1)))
    known = {str(d.host_id) for d in account.deployments}
    if action not in ACTIONS or not host_ids or any(h not in known for h in host_ids):
        raise api_error(409, ErrorCode.ACCOUNTS_NOT_DEPLOYED)
    ticket = FwSecretTicket(account_id=account.id, action=action, host_ids=sorted(set(host_ids)), owner_id=owner_id, approval_id=approval_id,
                            created_at=_now(), expires_at=_now() + timedelta(minutes=TICKET_MINUTES))
    db.add(ticket)
    await db.commit()
    await audit_service.persist(kind="fw_account", action="secret_ticket", status="ok", entity_id=str(account.id), entity_name=account.username,
                                details={"ticket_action": action, "hosts": len(ticket.host_ids), "approval": str(approval_id) if approval_id else None})
    return ticket


async def open_tickets(db: AsyncSession, user: AdminUser, account: FwAccount) -> list[FwSecretTicket]:
    return list((await db.scalars(select(FwSecretTicket).where(
        FwSecretTicket.owner_id == user.id, FwSecretTicket.account_id == account.id, FwSecretTicket.used_at.is_(None), FwSecretTicket.expires_at > _now())
        .order_by(FwSecretTicket.expires_at))).all())


# ── The preconditions ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _tls_checked(host: OpnsenseHost) -> bool:
    """Does the connection the client really makes check the certificate? Derived from what the client does (``verify=`` of httpx): False means NO checking, and that is
    what ``verify_argument`` answers when ``verify_tls`` is off, whatever pin is stored. A pin that cannot be loaded makes the client fail: also not checked here."""
    try:
        return tls_pin_service.verify_argument(host.verify_tls, host.tls_ca_pem) is not False
    except (ssl.SSLError, ValueError, TypeError):
        return False


async def _prepare(db: AsyncSession, account: FwAccount, host_ids: list, action: str, acknowledged: list[str] | None = None) -> list[tuple[OpnsenseHost, fw_account_live.Live, dict]]:
    """Everything that can be known before a firewall is written: the account is settled on each, no maintenance, a verified connection, the guard, the HA role. Raises
    (nothing was written) when any firewall has a block, or a risk that was not acknowledged (a role of the HA sync that cannot be told: a password or a seed may be
    replaced by the next sync, an API key is blocked outright)."""
    from app.services.host_maintenance_service import ensure_no_maintenance
    by_host = {d.host_id: d for d in account.deployments}
    hosts = []
    for host_id in host_ids:
        dep = by_host.get(host_id)
        if dep is None or dep.status in svc.OPEN or not dep.opnsense_fw_account_uuid or dep.ensure != "present":
            raise api_error(409, ErrorCode.ACCOUNTS_NOT_DEPLOYED)
        hosts.append(dep.host)
    await ensure_no_maintenance(db, hosts)
    names = {h.name for h in hosts}
    checks, out = [], []
    for host in hosts:
        findings = []
        if not _tls_checked(host):
            findings.append(_find("block", "accounts_secret_needs_verified_tls", host=host.name))
            checks.append(HostCheck(host, findings=findings))             # no connection is opened to a firewall whose certificate is not checked
            continue
        try:
            live = await fw_account_live.read(host)
        except OpnsenseAPIError as exc:
            findings.append(_find("block", "accounts_forbidden" if fw_account_live.is_forbidden(exc) else "accounts_unsupported" if fw_account_live.is_unsupported(exc)
                                  else "accounts_host_unreadable", host=host.name))
            checks.append(HostCheck(host, findings=findings))
            continue
        findings.extend(guard.evaluate(live.state, [guard.SecretAction(account.username, action)], live.mgmt, host=host.name))
        sync = await ha_sync_service.sync_role(db, host, ha_sync_service.USERS)
        if sync.role == "receiver" and (action == "api_key" or sync.source_host not in names):
            findings.append(_find("block", "accounts_apikey_on_sync_receiver" if action == "api_key" else "accounts_ha_sync_receiver", host=host.name, source=sync.source_host))
        elif sync.role == "unknown":
            # The role of the HA sync could not be read (or its target belongs to no node of the cluster): the firewall may be a receiver. A key made on a receiver is lost at the
            # next sync, so it is blocked; a password or a seed may be written when the person knows and says so.
            findings.append(_find("block" if action == "api_key" else "risk", "accounts_apikey_ha_unclear" if action == "api_key" else "accounts_secret_ha_unclear",
                                  host=host.name, unreadable=", ".join(sync.unreadable) or host.name))
        row = live.user(account.username)
        if row is None:
            raise api_error(409, ErrorCode.ACCOUNTS_NOT_DEPLOYED)               # the account is not (any more) on the firewall under this name
        checks.append(HostCheck(host, live=live, findings=findings))
        out.append((host, live, row))
    refuse_blocks(checks)
    require_risks_acknowledged(checks, acknowledged)
    return out


async def _record(db: AsyncSession, account: FwAccount, host: OpnsenseHost, action: str, status: str, user: AdminUser, *, via_ticket: bool, extra: dict | None = None) -> None:
    await _audit(str(account.id), account.username, str(host.id), host.name, action, status, user.username, via_ticket=via_ticket, extra=extra)


async def _audit(account_id: str, account_name: str, host_id: str, host_name: str, action: str, status: str, by: str, *, via_ticket: bool, extra: dict | None = None) -> None:
    """Plain values only: callable after a rollback, when no loaded object may be touched any more."""
    await audit_service.persist(kind="fw_account", action=AUDIT_ACTION[action], status=status, entity_id=account_id, entity_name=account_name, host_id=host_id,
                                host_name=host_name, details={"by": by, **({"via_ticket": True} if via_ticket else {}), **(extra or {})})


async def _save_state(db: AsyncSession, dep, **fields) -> None:
    """Only the STATE of a secret (set / when / by whom) goes into the deployment row; the audit listener of the deployments is told this is no deploy."""
    for name, value in fields.items():
        setattr(dep, name, value)
    dep._skip_audit = True
    await db.flush()
    dep._skip_audit = False


def _failure(exc: BaseException) -> str:
    return "ambiguous" if isinstance(exc, OpnsenseAmbiguousError) else "refused"


async def _write_each(db: AsyncSession, user: AdminUser, account: FwAccount, prepared: list, action: str, ticket_id: uuid.UUID | None, write, state: dict) -> list[dict]:
    """Write to each prepared firewall in turn. A result is ``ok``; ``failed`` (the firewall answered with a refusal: nothing was written there); or ``uncertain`` (the outcome is
    unknown: a lost answer, a server error, ANY other error after the request may have gone out, also one of the database). The state of the deployment row is only touched
    after a write that was answered. Nothing here can end the loop with an exception: a person who is owed a seed must get it."""
    deps = {d.host_id: d for d in account.deployments}
    account_id, account_name, by = str(account.id), account.username, user.username        # plain values: after a rollback no loaded object may be read any more
    results = []
    for host, _live, row in prepared:
        host_id, entry = host.id, {"host_id": str(host.id), "host_name": host.name}
        try:
            await write(host, row)
        except OpnsenseAPIError as exc:
            reason = _failure(exc)
            entry.update(status="uncertain" if reason == "ambiguous" else "failed", reason=reason)
        except Exception:                                    # noqa: BLE001 - a write that may have happened is never reported as not done
            entry.update(status="uncertain", reason="ambiguous")
        else:
            entry.update(status="ok")
        try:
            if entry["status"] == "ok":
                await _save_state(db, deps[host_id], **state)
                await _audit(account_id, account_name, str(host_id), entry["host_name"], action, "ok", by, via_ticket=ticket_id is not None)
            else:
                await _audit(account_id, account_name, str(host_id), entry["host_name"], action, "failed", by, via_ticket=ticket_id is not None, extra={"reason": entry["reason"]})
        except Exception:                                    # noqa: BLE001 - the firewall has it (or may have it) whatever the book-keeping says
            await db.rollback()
            if entry["status"] == "ok":
                entry.update(status="uncertain", reason="ambiguous")
        results.append(entry)
    try:
        await db.commit()
    except Exception:                                        # noqa: BLE001
        await db.rollback()
    return results


# ── The three actions ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def set_password(db: AsyncSession, user: AdminUser, account: FwAccount, host_ids: list, password: str, acknowledged: list[str] | None = None) -> list[dict]:
    """Set ``password`` on the chosen firewalls. Answers per firewall ``ok`` or ``failed`` (``reason``: refused or ambiguous); raises when nothing could be set. The password
    is not kept. Checked BEFORE a ticket is used, so a password that does not fit never costs one."""
    try:
        wire.check_password(password, account.username)
    except wire.PasswordProblem as problem:
        raise api_error(422, ErrorCode.ACCOUNTS_PASSWORD_INVALID, reason=problem.reason) from None
    await refuse_receivers(db, account, host_ids, "password")
    ticket = await find_ticket(db, user, account, "password", [str(h) for h in host_ids])
    ticket_id = ticket.id if ticket else None
    prepared = await _prepare(db, account, host_ids, "password", acknowledged)
    await _use(db, ticket)

    name = account.username

    async def write(host, row):
        await opnsense_client.set_fw_user_password(host, row["uuid"], name, password)

    stamp = {"password_state": "set", "password_set_at": _now(), "password_set_by": user.username[:150]}
    results = await _write_each(db, user, account, prepared, "password", ticket_id, write, stamp)
    for r in results:                                        # the answer of a password knows two words: done or not (``reason`` says whether it may have been done)
        if r["status"] == "uncertain":
            r["status"] = "failed"
    return await _finish(db, results, ticket_id)


async def new_otp(db: AsyncSession, user: AdminUser, account: FwAccount, host_ids: list, issuer: str, acknowledged: list[str] | None = None) -> dict:
    """Make ONE new OTP seed and write it to the chosen firewalls. Answers once with the seed and the URI whenever a write succeeded OR MAY HAVE (``uncertain``: the seed is
    on the firewall, or not, and the person is better off holding it); only when every firewall plainly refused is there nothing to hand out."""
    if not wire.valid_issuer(issuer):
        raise api_error(422, ErrorCode.ACCOUNTS_INPUT_INVALID, field="issuer")
    await refuse_receivers(db, account, host_ids, "otp")
    ticket = await find_ticket(db, user, account, "otp", [str(h) for h in host_ids])
    ticket_id = ticket.id if ticket else None
    prepared = await _prepare(db, account, host_ids, "otp", acknowledged)
    await _use(db, ticket)
    seed, name = wire.new_otp_seed(), account.username

    async def write(host, row):
        await opnsense_client.set_fw_user_otp_seed(host, row["uuid"], name, seed)

    results = await _write_each(db, user, account, prepared, "otp", ticket_id, write, {"otp_state": "set", "otp_set_at": _now()})
    if any(r["status"] in ("ok", "uncertain") for r in results):
        return {"hosts": results, "seed": seed, "uri": wire.otp_uri(name, seed, issuer)}
    return {"hosts": await _finish(db, results, ticket_id)}      # every firewall refused: raises


async def create_api_key(db: AsyncSession, user: AdminUser, account: FwAccount, host_id: uuid.UUID) -> dict:
    """Create an API key of the account on ONE firewall. The key and the secret are in the answer once; nothing of them is kept."""
    await refuse_receivers(db, account, [host_id], "api_key")
    ticket = await find_ticket(db, user, account, "api_key", [str(host_id)])
    ticket_id = ticket.id if ticket else None
    prepared = await _prepare(db, account, [host_id], "api_key")
    host, _live, _row = prepared[0]
    await _use(db, ticket)
    try:
        made = await opnsense_client.add_fw_api_key(host, account.username)
    except OpnsenseAPIError as exc:
        await _record(db, account, host, "api_key", "failed", user, via_ticket=ticket_id is not None, extra={"reason": _failure(exc)})
        if not isinstance(exc, OpnsenseAmbiguousError):
            await _give_back(db, ticket_id)
        raise api_error(502, ErrorCode.ACCOUNTS_SECRET_FAILED, host=host.name, ambiguous=isinstance(exc, OpnsenseAmbiguousError)) from None
    await _record(db, account, host, "api_key", "ok", user, via_ticket=ticket_id is not None, extra={"key_hint": made.hint})
    return {"host_id": str(host.id), "host_name": host.name, "key": made.key, "secret": made.secret, "key_hint": made.hint}


async def _finish(db: AsyncSession, results: list[dict], ticket_id: uuid.UUID | None) -> list[dict]:
    if not any(r["status"] == "ok" for r in results):
        ambiguous = any(r.get("reason") == "ambiguous" for r in results)           # a lost answer may still have been executed: the ticket stays used
        if not ambiguous:
            await _give_back(db, ticket_id)
        raise api_error(502, ErrorCode.ACCOUNTS_SECRET_FAILED, host=", ".join(r["host_name"] for r in results), ambiguous=ambiguous)
    return results
