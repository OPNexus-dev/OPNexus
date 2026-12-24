"""Which firewalls need an approval (R18): the ONE place that decides "does this host need one" (DESIGN-APPROVAL 6.2 and 6.4).

Mode "off" (default): none. "all": every firewall. "selected": the firewalls in ``approval_hosts`` and every cluster partner of
one of them (a CARP pair is always required together: an unselected node could otherwise take the change around the pair).
Reading never writes: while the mode is off (or the row is missing, a freshly cleaned table) nothing is looked at beyond the row.

Q-1 (1.47): besides the firewall the duty has an AREA (the kind of change: policy, vpn, certificates, network, ... see
``approval_registry.APPROVAL_AREAS``). The settings name the areas that are NOT under the duty (``exempt_areas``, empty = all of them). A call
whose area is unknown (None) is the strictest case: the duty applies to it whichever areas are exempt.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.approval import ApprovalHost, ApprovalSettings
from app.models.host import OpnsenseHost
from app.models.user import AdminUser
from app.services import approval_registry as registry
from app.singleton import SINGLETON_ID

DECIDE = "approvals.decide"


async def read_settings(db: AsyncSession) -> ApprovalSettings | None:
    """The settings row, or None (= off). Never creates it: the gate runs inside every deploy and must not write."""
    return await db.get(ApprovalSettings, SINGLETON_ID)


async def selected_host_ids(db: AsyncSession) -> set[uuid.UUID]:
    return set((await db.scalars(select(ApprovalHost.host_id))).all())


def is_on(settings: ApprovalSettings | None) -> bool:
    return settings is not None and settings.mode in ("all", "selected")


def level_of(mode: str | None, picked) -> int:
    """How strict the duty effectively is: 0 none (mode "off", or "selected" with no firewall picked: nothing is required then, so it
    counts as off), 1 the picked firewalls, 2 all. ``picked`` is whatever is truthy when a firewall is picked."""
    if mode == "all":
        return 2
    return 1 if mode == "selected" and picked else 0


async def duty_active(db: AsyncSession, settings: ApprovalSettings | None = None) -> bool:
    """Does the duty require anything at all right now (what the navigation and the buttons may rely on)."""
    settings = settings if settings is not None else await read_settings(db)
    if not is_on(settings):
        return False
    return level_of(settings.mode, await selected_host_ids(db) if settings.mode == "selected" else None) > 0


def exempt_of(settings: ApprovalSettings | None) -> frozenset[str]:
    """The areas that are not under the duty. Reading is strict: a value that is not a list, an entry that is not a key of the catalogue (an area a
    later release renamed or dropped) counts for nothing, so a damaged or outdated value can only make the duty larger, never smaller."""
    raw = getattr(settings, "exempt_areas", None)
    if not isinstance(raw, (list, tuple)):
        return frozenset()
    return frozenset(a for a in raw if isinstance(a, str) and a in registry.APPROVAL_AREAS)


def covers_area(settings: ApprovalSettings | None, approval_area) -> bool:
    """Is a call of this area under the duty (as far as the area goes: the firewall is a separate question, ``requires``)? ``approval_area`` is
    one key, None (unknown: strict, always covered), or several (a batch of two areas: covered when any of them is; none named: strict)."""
    if approval_area is None:
        return True
    areas = (approval_area,) if isinstance(approval_area, str) else tuple(approval_area)
    if not areas:
        return True
    exempt = exempt_of(settings)
    return any(a is None or a not in exempt for a in areas)


def areas_under_duty(settings: ApprovalSettings | None) -> list[str]:
    """The positive view of the settings: every area of the catalogue that is not exempt, in catalogue order."""
    exempt = exempt_of(settings)
    return [a for a in registry.APPROVAL_AREAS if a not in exempt]


def weakenings(old: dict, new: dict) -> list[str]:
    """What a settings change takes away from the duty (F2). ``old``/``new``: mode, applies_to, allow_self_approval, hosts (the picked
    firewalls with their cluster partners), exempt_areas (optional: the areas that are not under the duty). Codes: switched_off, mode_lowered,
    hosts_removed, areas_removed, non_approvers, self_approval."""
    before, after = level_of(old["mode"], old["hosts"]), level_of(new["mode"], new["hosts"])
    out: list[str] = []
    if before > 0 and after == 0:
        out.append("switched_off")
    elif after < before:
        out.append("mode_lowered")
    if after > 0 and before > 0 and new["mode"] == "selected" and old["mode"] == "selected" and set(old["hosts"]) - set(new["hosts"]):
        out.append("hosts_removed")
    # An area taken out of the duty while it stays on. Not when it is switched on (the duty is stronger then: LD-3), not when it is switched off
    # (that is "switched_off"), and an area taken back in is no weakening.
    if before > 0 and after > 0 and set(new.get("exempt_areas") or ()) - set(old.get("exempt_areas") or ()):
        out.append("areas_removed")
    # Switching the duty ON (nothing required before, something now) makes it stronger, whatever else is set with it: those settings take nothing away
    # from a duty that did not exist (live 1.44 LD-3: off -> selected with self-approval raised "approval duty switched off").
    switched_on = before == 0 and after > 0
    if new["applies_to"] == "non_approvers" and old["applies_to"] != "non_approvers" and not switched_on:
        out.append("non_approvers")
    if new["allow_self_approval"] and not old["allow_self_approval"] and not switched_on:
        out.append("self_approval")
    return out


async def requires(db: AsyncSession, host: OpnsenseHost, settings: ApprovalSettings | None = None, selected: set[uuid.UUID] | None = None, *,
                   approval_area=None) -> bool:
    """Does a change to this firewall need an approval? ``settings`` (and ``selected``, the picked firewalls) may be passed to save a read.
    ``approval_area`` is the area of the change (see ``covers_area``); the default None is the strictest case, so a caller that names no area
    keeps the behaviour from before Q-1. Order: mode, area (only the row that is read already), firewall."""
    settings = settings if settings is not None else await read_settings(db)
    if not is_on(settings):
        return False
    if not covers_area(settings, approval_area):
        return False
    if settings.mode == "all":
        return True
    selected = selected if selected is not None else await selected_host_ids(db)
    if not selected:
        return False
    if host.id in selected:
        return True
    if host.cluster_name:
        partners = (await db.scalars(select(OpnsenseHost.id).where(OpnsenseHost.cluster_name == host.cluster_name))).all()
        return any(partner in selected for partner in partners)
    return False


async def required_hosts(db: AsyncSession, hosts, settings: ApprovalSettings | None = None, *, approval_area=None) -> list[OpnsenseHost]:
    """Of these firewalls, the ones that need an approval (in the order given, without duplicates). ``approval_area``: see ``requires``."""
    settings = settings if settings is not None else await read_settings(db)
    if not is_on(settings) or not covers_area(settings, approval_area):
        return []
    out, seen = [], set()
    for host in hosts:
        if host is None or host.id in seen:
            continue
        seen.add(host.id)
        if await requires(db, host, settings, approval_area=approval_area):
            out.append(host)
    return out


async def expanded_host_ids(db: AsyncSession, host_ids) -> list[uuid.UUID]:
    """The selected firewalls plus their cluster partners, as the settings page shows them ("partners are included automatically")."""
    ids = set(host_ids)
    if not ids:
        return []
    names = set((await db.scalars(select(OpnsenseHost.cluster_name).where(
        OpnsenseHost.id.in_(ids), OpnsenseHost.cluster_name.is_not(None), OpnsenseHost.cluster_name != ""))).all())   # "" is "no cluster", like in requires()
    if names:
        ids |= set((await db.scalars(select(OpnsenseHost.id).where(OpnsenseHost.cluster_name.in_(names)))).all())
    return sorted(ids, key=str)


async def approver_account_ids(db: AsyncSession) -> list[uuid.UUID]:
    """The accounts that may decide (hold ``approvals.decide`` through their role, custom roles included). Counted at every use,
    never cached: a second approver account ends the self-approval exception at once (DESIGN-APPROVAL 7.2)."""
    from app.services import permission_service
    counts = (await db.execute(select(AdminUser.role, func.count()).group_by(AdminUser.role))).all()
    deciding_roles = [role for role, _ in counts if DECIDE in await permission_service.role_permissions(db, role)]
    if not deciding_roles:
        return []
    return list((await db.scalars(select(AdminUser.id).where(AdminUser.role.in_(deciding_roles)).order_by(AdminUser.id))).all())


def holds_decide(held) -> bool:
    return DECIDE in (held or ())


async def ensure_session_for_approver_grant(db: AsyncSession, request, granted) -> None:
    """While the duty is on, a call made with an API TOKEN may not create another approver or take over / remove an existing one: a new
    account with a role that holds ``approvals.decide``, a role change that gives one, a role that is given the right, an SSO group that
    leads to such a role, and every change of the sign-in or the existence of an account that holds it (``granted`` is then what that
    account holds). Otherwise one token (scope admin) could make its own second pair of eyes or become the only one (DESIGN-APPROVAL 7.2).
    A person at a browser still can; with the duty off nothing changes."""
    if getattr(request.state, "api_token", None) is None or DECIDE not in (granted or ()):
        return
    if is_on(await read_settings(db)):
        raise api_error(403, ErrorCode.API_TOKEN_SCOPE_FORBIDDEN, scope="session")


async def required_scope(db: AsyncSession) -> set[uuid.UUID] | None:
    """The firewalls a "selected" duty covers right now (the picked ones with their cluster partners); None when the duty is not in that
    mode (off: nothing to protect; all: no firewall change can make it smaller)."""
    settings = await read_settings(db)
    if settings is None or settings.mode != "selected":
        return None
    return set(await expanded_host_ids(db, await selected_host_ids(db)))


async def settle_host_change(db: AsyncSession, request, before: set[uuid.UUID] | None, *, actor: str, host: OpnsenseHost, gone: uuid.UUID | None = None) -> list[str]:
    """A change to a firewall's master data (its cluster pairing, its deletion) may make the "selected" duty cover fewer firewalls without
    anybody touching the settings (a partner that leaves its cluster, the only picked firewall that is deleted). Call it after the change
    is flushed: ``before`` is ``required_scope`` from before it. A token may not do that (403, nothing is written); a person may, and it is
    recorded like the same change in the settings (audit entry ``approval_settings``, which raises the message "approval duty weakened"; an
    emptied selection counts as off and withdraws what waits). ``gone`` is a firewall that was deleted: it does not count as lost.
    Returns the weakening codes (empty when the duty covers everything it covered, apart from ``gone``). The caller commits."""
    if before is None:
        return []
    after = set(await expanded_host_ids(db, await selected_host_ids(db)))
    base = {"mode": "selected", "applies_to": "everyone", "allow_self_approval": False}
    weakened = weakenings({**base, "hosts": before}, {**base, "hosts": after})
    if "hosts_removed" in weakened and not (before - after - ({gone} if gone else set())):
        weakened.remove("hosts_removed")
    if not weakened:
        return []
    if getattr(request.state, "api_token", None) is not None:
        raise api_error(403, ErrorCode.API_TOKEN_SCOPE_FORBIDDEN, scope="session")
    from app.services import audit_service
    switched_off = "switched_off" in weakened
    withdrawn = await withdraw_open_requests(db, "approvals_disabled", actor) if switched_off else []
    names = {h.id: h.name for h in (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.id.in_(before | after)))).all()}
    names[host.id] = host.name
    db.add(audit_service.make_event(
        kind="approval_settings", action="edit", status="accepted", entity_id="approvals",
        message="Freigabepflicht ausgeschaltet" if switched_off else "Freigabepflicht abgeschwächt",
        details={"changes": {"hosts": {"old": sorted(names.get(h, str(h)) for h in before), "new": sorted(names.get(h, str(h)) for h in after)}},
                 "withdrawn": [str(w) for w in withdrawn], "weakened": weakened, "switched_off": switched_off, "cause": "host_change",
                 "host": host.name}))
    return weakened


async def withdraw_open_requests(db: AsyncSession, close_reason: str, actor: str) -> list[uuid.UUID]:
    """Close every OPEN request as withdrawn (the duty was switched off: nothing is waiting for a decision any more). A request that is
    being executed right now ("approved") is left alone. One audit entry per request; the caller commits."""
    from app.models.approval import ApprovalItem, ApprovalRequest
    from app.services import audit_service
    now = datetime.now(timezone.utc)
    rows = list((await db.scalars(select(ApprovalRequest).where(ApprovalRequest.status == "open").with_for_update())).all())
    for row in rows:
        row.status, row.close_reason, row.updated_at = "withdrawn", close_reason, now
        await db.execute(update(ApprovalItem).where(ApprovalItem.request_id == row.id).values(active=False))
        db.add(audit_service.make_event(kind="approval", action="withdraw", status="accepted", entity_id=str(row.id),
                                        message=f"Antrag zurückgezogen: {close_reason}",
                                        details={"route_key": row.route_key, "close_reason": close_reason, "by": actor, "requested_by": row.requested_by_name}))
    return [row.id for row in rows]
