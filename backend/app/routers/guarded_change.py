"""Guarded Change alpha (lab): guarded single filter-rule changes with injected client tests on the firewall.

    GET    /guarded-change/hosts/{id}/capability         plugin version / support / open firewall operations (live)
    POST   /guarded-change/hosts/{id}/preflight          live coverage check for an interface + test IP
    GET    /guarded-change/hosts/{id}/rules              the firewall's MVC filter rules (to pick one to change)
    GET    /guarded-change/profiles                      test profiles
    POST   /guarded-change/profiles                      create
    PUT    /guarded-change/profiles/{id}                 edit
    DELETE /guarded-change/profiles/{id}                 delete
    GET    /guarded-change/operations                    operations, newest first
    POST   /guarded-change/hosts/{id}/operations         start one on this firewall (idempotent with request_key; four-eyes duty)
    GET    /guarded-change/operations/{id}               one operation with all evidence
    POST   /guarded-change/operations/{id}/keep          basic protection: keep the change (after the access check)
    POST   /guarded-change/operations/{id}/abort         roll back now / cancel before the change
    POST   /guarded-change/operations/{id}/acknowledge   Kenntnisnahme (who saw it) - releases NOTHING
    POST   /guarded-change/operations/{id}/resolve       manual resolution, verified by the firewall: releases the lock if verified
    POST   /guarded-change/operations/{id}/release-unverified   admin: released without proof (lock + alarm stay until the
                                                     firewall journal is reconciled; see service.release_unverified)
    GET    /guarded-change/locks                         firewalls whose write lock is held
    GET    /guarded-change/alerts                        r6: firewall alarms (late / outside an operation), newest first
    POST   /guarded-change/alerts/{id}/verify            r6: the firewall verifies the protection state; clears blocking alarms
    POST   /guarded-change/alerts/{id}/acknowledge       r6: Kenntnisnahme of an alarm (never clears a blocking one)
    POST   /guarded-change/rollouts                      ordered operations on several firewalls (stops at the first non-success)
    GET    /guarded-change/rollouts                      rollouts
"""
import re
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.exc import StaleDataError

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.models.guarded_change import GuardedChangeOperation, GuardedChangeProfile, GuardedChangeRollout
from app import permissions
from app.routers.auth import resolve_user
from app.services import opnsense_client as client
from app.services import alias_service
from app.services.guarded_change import engine, fwapi, rule_link, service

router = APIRouter(prefix="/guarded-change", tags=["guarded_change"])


class ProfileIn(BaseModel):
    name: str = ""
    host_id: uuid.UUID
    source_iface: str
    test_ip: str
    probes: list[dict]
    window_seconds: int = 300
    is_default: bool | None = None      # the profile "Deploy guarded" uses on this firewall (None = leave as it is)


class OperationIn(BaseModel):
    profile_id: uuid.UUID | None = None          # "full" (with tests): the test profile; "basic": none
    level: Literal["full", "basic"] = "full"
    window_seconds: int | None = None            # basic only (with tests: the profile's window)
    change: dict
    request_key: str | None = Field(default=None, max_length=80)
    source_rule_id: uuid.UUID | None = None     # "deploy guarded": the OPNexus rule this change deploys (rule_link.py)
    source_rule_action: Literal["deploy", "remove"] = "deploy"   # "remove": the guarded removal of that rule from this firewall
    comment: str | None = Field(default=None, max_length=500)   # of a guarded rule deploy (R4), mandatory like the normal deploy's


class NoteIn(BaseModel):
    note: str


class PreflightIn(BaseModel):
    source_iface: str
    test_ip: str


class RolloutIn(BaseModel):
    name: str = ""
    steps: list[dict]
    mode: str = "sequential"        # B5.5: "linked" = one window on all firewalls, confirmed or rolled back together
    delete_rule_after: uuid.UUID | None = None   # "delete guarded": every step removes THIS rule; OPNexus deletes it after the last
    auto_keep: bool = False          # basic steps on two or more firewalls: kept after the access check, without a click
    request_key: str | None = Field(default=None, max_length=70)
    comment: str | None = Field(default=None, max_length=500)    # one comment for every rule deploy among the steps (R4)


async def _actor(request: Request, db: AsyncSession) -> str:
    user = await resolve_user(request, db)
    return getattr(user, "username", None) or "unknown"


async def _host(db, host_id) -> OpnsenseHost:
    host = await db.get(OpnsenseHost, host_id)
    if host is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return host


def _profile_read(p: GuardedChangeProfile) -> dict:
    return {"id": p.id, "name": p.name, "host_id": p.host_id, "source_iface": p.source_iface, "test_ip": p.test_ip,
            "probes": p.probes, "window_seconds": p.window_seconds, "is_default": bool(p.is_default), "created_by": p.created_by,
            "created_at": p.created_at, "updated_at": p.updated_at}


DISPLAY = {"confirmed": "bestätigt", "rolled_back": "zurückgerollt", "conflict": "Konflikt / manueller Eingriff erforderlich",
           "failed": "fehlgeschlagen", "inconclusive": "nicht schlüssig", "refused": "nicht gestartet (abgelehnt)"}


def _op_read(op: GuardedChangeOperation, full: bool = False) -> dict:
    fw = op.fw_status or {}
    out = {"id": op.id, "host_id": op.host_id, "host_name": op.host_name, "profile_id": op.profile_id,
           "level": op.level, "auto_keep": bool((op.profile or {}).get("auto_keep")),
           "keep_requested_by": (service.keep_request(op) or {}).get("actor"),
           "profile": op.profile, "change": service.redact_change(op.change), "state": op.state, "outcome": op.outcome,
           "outcome_label": DISPLAY.get(op.outcome or "", None), "change_state": op.change_state,
           "holds_lock": op.holds_lock, "fw_state": op.fw_state, "deadline_at": op.deadline_at,
           "window_seconds": op.window_seconds, "message": op.message, "created_by": op.created_by,
           "created_at": op.created_at, "finished_at": op.finished_at, "rollout_id": op.rollout_id,
           "rollout_step": op.rollout_step, "acknowledged_by": op.acknowledged_by, "acknowledged_at": op.acknowledged_at,
           "ack_note": op.ack_note, "rule_uuid": fw.get("uuid") or op.change.get("uuid"),
           "overdue_since": op.overdue_since, "resolution": op.resolution, "resolved_by": op.resolved_by,
           "resolved_at": op.resolved_at, "resolution_note": op.resolution_note,
           "needs_manual_action": op.holds_lock and (op.state in ("done", "overdue", "released")),
           "test_verdicts": {"pre": (op.pretest or {}).get("overall"), "post": (op.posttest or {}).get("overall")}}
    if full:
        out.update(capability=op.capability, preflight=op.preflight, pretest=op.pretest, posttest=op.posttest,
                   events=op.events, fw_status=fw, comparison=fw.get("comparison"),
                   manual_action=engine.MANUAL_DE.get(fw.get("state")) if op.holds_lock else None,
                   readiness=fw.get("readiness"), resolution_detail=op.resolution_detail)
    return out


# ------------------------------------------------------------------ firewall (live)

@router.get("/hosts/{host_id}/capability")
async def capability(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await _host(db, host_id)
    try:
        cap = await fwapi.info(host)
    except client.OpnsenseAPIError as exc:
        return {"reachable": False, "supported": False, "problems": [str(exc)[:300]]}
    return {"reachable": True, "supported": not fwapi.capability_problems(cap), "problems": fwapi.capability_problems(cap),
            "info": cap}


@router.get("/hosts/{host_id}/protection")
async def protection(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Which protection this firewall can give right now: the setup page and the preselection in the deploy dialog read
    this. "basic" needs the plugin and nothing else; "full" (with tests) needs a default test profile as well. Read-only on
    the firewall (info and preflight)."""
    from app.services.guarded_change import gate
    host = await _host(db, host_id)
    prof = await db.scalar(select(GuardedChangeProfile).where(GuardedChangeProfile.host_id == host.id,
                                                              GuardedChangeProfile.is_default.is_(True)).limit(1))
    out = {"plugin": "ready", "detail": None, "plugin_version": None, "opnsense_version": None,
           "locked": await gate.holder(db, host.id) is not None, "default_profile_id": prof.id if prof else None,
           "rules_only": False,
           "basic": {"possible": False, "blockers": []},
           "full": {"possible": False, "blockers": [] if prof else ["no_profile"]}}
    try:
        cap = await fwapi.info(host, timeout=20.0)
        out["plugin_version"], out["opnsense_version"] = cap.get("plugin_version"), cap.get("opnsense_version")
        out["rules_only"] = cap.get("support") == "selftest"       # this version is admitted by the self-test: rules only
        problems = fwapi.capability_problems(cap)
        if problems:
            old = fwapi._version(cap.get("plugin_version")) < fwapi.MIN_PLUGIN if cap.get("status") == "ok" else False
            out.update(plugin="too_old" if old else "unsupported", detail="; ".join(problems))
            return out
        basic = None
        if prof is not None:
            pf = await fwapi.preflight(host, prof.source_iface, prof.test_ip)
            out["full"] = {"possible": bool(pf.get("supported")) and pf.get("status") in (None, "ok"),
                           "blockers": sorted({str(b.get("code")) for b in pf.get("blockers") or []})}
            basic = pf.get("basic")
        if not fwapi.basic_supported(cap):
            out["basic"] = {"possible": False, "blockers": ["plugin_old"]}
            return out
        if basic is None:
            basic = await fwapi.preflight_basic(host)
        out["basic"] = {"possible": bool(basic.get("supported")) and basic.get("status") in (None, "ok"),
                        "blockers": sorted({str(b.get("code")) for b in basic.get("blockers") or []})}
    except client.OpnsenseForbiddenError as exc:
        out.update(plugin="no_right", detail=str(exc)[:300])
    except client.OpnsenseAPIError as exc:
        out.update(plugin="not_installed" if getattr(exc, "status", None) == 404 else "unreachable", detail=str(exc)[:300])
    return out


@router.get("/hosts/{host_id}/wireguard")
async def wireguard_objects(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Beta 2.2: the firewall's WireGuard instances and peers for the peer change (public keys only; read-only)."""
    host = await _host(db, host_id)
    try:
        r = await fwapi.objects(host)
    except client.OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.GUARDED_CHANGE_FIREWALL_ERROR, detail=str(exc)[:300]) from exc
    if r.get("status") not in (None, "ok"):
        raise api_error(502, ErrorCode.GUARDED_CHANGE_FIREWALL_ERROR, detail=str(r.get("detail") or r.get("code"))[:300])
    return r.get("wireguard") or {"general": None, "instances": {}, "peers": {}}


@router.get("/hosts/{host_id}/interfaces")
async def source_interfaces(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Plugin >= 0.1.39: the firewall's assigned interfaces for the source-interface choice of a test profile (device,
    name, live addresses, whether it can be a test source). Read-only, through the Guarded Change API (no further right)."""
    host = await _host(db, host_id)
    try:
        r = await fwapi.objects(host)
    except client.OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.GUARDED_CHANGE_FIREWALL_ERROR, detail=str(exc)[:300]) from exc
    if r.get("status") not in (None, "ok"):
        raise api_error(502, ErrorCode.GUARDED_CHANGE_FIREWALL_ERROR, detail=str(r.get("detail") or r.get("code"))[:300])
    return {"interfaces": r.get("interfaces"), "supported": "interfaces" in r}   # supported False: older plugin


class TestIpIn(BaseModel):
    source_iface: str = Field(min_length=1, max_length=40, pattern=r"^[A-Za-z0-9_.]+$")
    family: str = Field(default="inet", pattern=r"^inet6?$")      # 0.1.35: IPv6 test client


@router.post("/hosts/{host_id}/testip-suggest")
async def testip_suggest(host_id: uuid.UUID, payload: TestIpIn, db: AsyncSession = Depends(get_db)):
    """Free addresses for the test client of a profile: the firewall proposes them (never in a DHCP range, never a
    reservation, nothing answers by ARP); the test IPs of every Guarded Change profile in OPNexus are avoided, because several
    firewalls can share one LAN. Read-only for the firewall's configuration."""
    host = await _host(db, host_id)
    avoid = sorted({p.test_ip for p in (await db.scalars(select(GuardedChangeProfile))).all() if p.test_ip})
    try:
        r = await fwapi.testip_suggest(host, payload.source_iface, avoid, payload.family)
    except client.OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.GUARDED_CHANGE_FIREWALL_ERROR, detail=str(exc)[:300]) from exc
    if r.get("status") not in (None, "ok"):
        raise api_error(502, ErrorCode.GUARDED_CHANGE_FIREWALL_ERROR, detail=str(r.get("detail") or r.get("code"))[:300])
    return r.get("suggestion") or {"ok": False, "candidates": []}


class PreviewIn(BaseModel):
    profile_id: uuid.UUID
    change: dict


class StartNotesIn(BaseModel):
    profile_id: uuid.UUID | None = None          # None: basic protection
    change: dict


@router.post("/hosts/{host_id}/preview")
async def preview_change(host_id: uuid.UUID, payload: PreviewIn, db: AsyncSession = Depends(get_db)):
    """B5.6: what a change would do BEFORE it is started - which rules it takes traffic from, which rule decides after a
    delete, how many current connections are in its area, a suggested post-test. Read-only on the firewall."""
    host = await _host(db, host_id)
    prof = await db.get(GuardedChangeProfile, payload.profile_id)
    if prof is None or prof.host_id != host.id:
        raise api_error(404, ErrorCode.GUARDED_CHANGE_NOT_FOUND)
    change = {k: v for k, v in service.validate_change(payload.change).items() if k != "management_path"}
    try:
        r = await fwapi.preview(host, change, prof.source_iface, prof.test_ip)
    except client.OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.GUARDED_CHANGE_FIREWALL_ERROR, detail=str(exc)[:300]) from exc
    if r.get("status") not in (None, "ok"):
        raise api_error(502, ErrorCode.GUARDED_CHANGE_FIREWALL_ERROR, detail=str(r.get("detail") or r.get("code"))[:300])
    return r.get("preview") or {"supported": False, "notes": ["no preview from the firewall (plugin older than 0.1.30?)"]}


@router.post("/hosts/{host_id}/start-notes")
async def start_notes_(host_id: uuid.UUID, payload: StartNotesIn, db: AsyncSession = Depends(get_db)):
    """Review M13: what to say next to the start button about exactly this change. Reads nothing from the firewall. A
    "management_port" note also means: no auto-keep (the rollout route refuses it with the same judgement)."""
    from app.services.guarded_change import start_notes
    host = await _host(db, host_id)
    change = service.validate_change(payload.change)
    if payload.profile_id is None:
        return {"notes": await start_notes.notes_on_host(db, host, change, None)}
    prof = await db.get(GuardedChangeProfile, payload.profile_id)
    if prof is None or prof.host_id != host.id:
        raise api_error(404, ErrorCode.GUARDED_CHANGE_NOT_FOUND)
    return {"notes": await start_notes.notes_on_host(db, host, change, {"probes": prof.probes, "test_ip": prof.test_ip})}


class SelftestIn(BaseModel):
    source_iface: str = Field(min_length=1, max_length=40, pattern=r"^[A-Za-z0-9_.]+$")


@router.post("/hosts/{host_id}/selftest")
async def selftest(host_id: uuid.UUID, payload: SelftestIn, request: Request, db: AsyncSession = Depends(get_db)):
    """Beta 1.6: admit an OPNsense version the plugin was not tested on by a self-test ON the firewall (it briefly adds
    and removes rules that only match TEST-NET addresses). Admin only; refused while an operation holds the firewall or
    other work (an unconfirmed deploy, maintenance, ...) is open on it."""
    from app.services import audit_service
    from app.services.guarded_change import gate
    host = await _host(db, host_id)
    actor = await _actor(request, db)
    # review L4: it writes rules, so it starts like a new operation (no write under way, no other work open) and no OPNexus
    # write and no Guarded Change start on this firewall runs beside it. It does NOT keep the exclusive slot for the minutes
    # it takes (review F3): it leaves a marker every writer sees, and an automatic revert passes it.
    await service.claim_slots(db, [host.id])
    holding = await gate.holder(db, host.id)
    if holding is not None:
        raise api_error(409, ErrorCode.GUARDED_CHANGE_LOCKED, **gate.lock_params(holding))
    # open confirmations, maintenance, restores ...: their automatic way back must not meet a self-test
    reasons = await service.busy_reasons(db, host)
    if reasons:
        raise api_error(409, ErrorCode.GUARDED_CHANGE_HOST_BUSY, reasons=reasons)
    async with gate.selftest_marked(host.id):
        await db.commit()                                  # releases the slot and the global lock; the marker stays
        try:
            r = await fwapi.selftest(host, payload.source_iface)
        except client.OpnsenseAPIError as exc:
            raise api_error(502, ErrorCode.GUARDED_CHANGE_FIREWALL_ERROR, detail=str(exc)[:300]) from exc
    st = r.get("selftest") or {}
    await audit_service.persist(kind="guarded_change", action="selftest", status="success" if st.get("passed") else "failed",
                                entity_id=str(host.id), entity_name=f"Guarded-Change-Selbsttest {host.name}"[:255],
                                host_id=str(host.id), host_name=host.name,
                                message=f"Selbsttest OPNsense {st.get('opnsense_version')}: {st.get('forms_ok')}/{st.get('forms')} "
                                        f"Regelformen {'bestanden' if st.get('passed') else 'nicht bestanden'} (von {actor})",
                                details={"status": r.get("status"), "code": r.get("code"), "passed": st.get("passed"),
                                         "opnsense_version": st.get("opnsense_version"), "cleanup_left": st.get("cleanup_left")})
    return r


@router.post("/hosts/{host_id}/preflight")
async def preflight(host_id: uuid.UUID, payload: PreflightIn, db: AsyncSession = Depends(get_db)):
    host = await _host(db, host_id)
    try:
        return await fwapi.preflight(host, payload.source_iface, payload.test_ip)
    except client.OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.GUARDED_CHANGE_FIREWALL_ERROR, detail=str(exc)[:300]) from exc


@router.get("/hosts/{host_id}/rules")
async def rules(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await _host(db, host_id)
    try:
        data = await client.search_rules(host, all_rows=True)
    except client.OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.GUARDED_CHANGE_FIREWALL_ERROR, detail=str(exc)[:300]) from exc
    managed = await _managed_rules(db, host.id)
    return {"rows": [{**{k: r.get(k) for k in ("uuid", "sequence", "enabled", "action", "interface", "direction", "protocol",
                                               "source_net", "destination_net", "destination_port", "description", "log")},
                      # a rule OPNexus deploys here is changed on the rules page, not directly on the firewall
                      "managed_rule_id": managed.get(str(r.get("uuid") or ""))}
                     for r in (data or {}).get("rows", [])]}


async def _managed_rules(db, host_id: uuid.UUID) -> dict[str, str]:
    """firewall rule uuid -> OPNexus rule id, for the rules OPNexus deploys to this firewall. Whatever the state of the deployment: one that
    was taken back or failed ("reverted", "error") still names a rule on the firewall, and the next deploy goes by the recorded payload."""
    from app.models.rule_deployment import RuleDeployment
    rows = (await db.execute(select(RuleDeployment.opnsense_rule_uuid, RuleDeployment.rule_id)
                             .where(RuleDeployment.host_id == host_id, RuleDeployment.opnsense_rule_uuid.is_not(None))
                             .order_by(RuleDeployment.deployed_at))).all()
    return {str(u): str(rid) for u, rid in rows}     # the newest record per firewall rule decides


async def _refuse_managed_changes(db, host_id: uuid.UUID, change: dict) -> None:
    """A direct change of a rule or an alias OPNexus manages would leave the central object behind (drift): a rule goes through
    the rules page ("Deploy guarded"), an alias through the alias page. What exists only on the firewall can still be changed here."""
    parts = change.get("parts") if change.get("type") == "changeset" else [change]
    parts = [p for p in parts or [] if isinstance(p, dict)]
    uuids = [str(p.get("uuid") or "") for p in parts if (p.get("type") or "rule") == "rule" and p.get("op") in ("set", "delete")]
    if uuids:
        managed = await _managed_rules(db, host_id)
        if any(u in managed for u in uuids):
            raise service.bad("Diese Regel verwaltet OPNexus: ändere oder lösche sie im Regel-Reiter und rolle sie dort geschützt aus")
    names = [str(p.get("name") or "") for p in parts if p.get("type") == "alias"]
    if names:
        managed = await alias_service.managed_names(db, host_id)
        if any(n in managed for n in names):
            raise service.bad("Diesen Alias verwaltet OPNexus: ändere ihn auf der Alias-Seite und rolle ihn dort aus")


# ------------------------------------------------------------------ profiles

@router.get("/profiles")
async def list_profiles(db: AsyncSession = Depends(get_db)):
    rows = (await db.scalars(select(GuardedChangeProfile).order_by(GuardedChangeProfile.created_at.desc()))).all()
    return [_profile_read(p) for p in rows]


@router.post("/profiles")
async def create_profile(payload: ProfileIn, request: Request, db: AsyncSession = Depends(get_db)):
    await _host(db, payload.host_id)
    data = service.validate_profile(payload.model_dump())
    p = GuardedChangeProfile(id=uuid.uuid4(), host_id=payload.host_id, created_by=await _actor(request, db), **data)
    others = (await db.scalars(select(GuardedChangeProfile).where(GuardedChangeProfile.host_id == payload.host_id))).all()
    db.add(p)
    # the first profile of a firewall is its default; a later one only when asked for
    await _set_default(db, p, True if (payload.is_default or not others) else False)
    await db.commit()
    return _profile_read(p)


async def _set_default(db, p: GuardedChangeProfile, value: bool | None) -> None:
    if value is None:
        return
    if value:
        for o in (await db.scalars(select(GuardedChangeProfile).where(GuardedChangeProfile.host_id == p.host_id,
                                                                    GuardedChangeProfile.id != p.id))).all():
            o.is_default = False
    p.is_default = value


@router.put("/profiles/{profile_id}")
async def edit_profile(profile_id: uuid.UUID, payload: ProfileIn, db: AsyncSession = Depends(get_db)):
    p = await db.get(GuardedChangeProfile, profile_id)
    if p is None:
        raise api_error(404, ErrorCode.GUARDED_CHANGE_NOT_FOUND)
    await _host(db, payload.host_id)
    for k, v in service.validate_profile(payload.model_dump()).items():
        setattr(p, k, v)
    if p.host_id != payload.host_id:
        p.is_default = False                  # a default belongs to its firewall
    p.host_id = payload.host_id
    await _set_default(db, p, payload.is_default)
    await db.commit()
    return _profile_read(p)


@router.delete("/profiles/{profile_id}")
async def delete_profile(profile_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    p = await db.get(GuardedChangeProfile, profile_id)
    if p is None:
        raise api_error(404, ErrorCode.GUARDED_CHANGE_NOT_FOUND)
    await db.delete(p)
    await db.commit()
    return {"deleted": True}


# ------------------------------------------------------------------ operations

@router.get("/operations")
async def list_operations(db: AsyncSession = Depends(get_db)):
    rows = (await db.scalars(select(GuardedChangeOperation).order_by(GuardedChangeOperation.created_at.desc()).limit(200))).all()
    return [_op_read(o) for o in rows]


AREA_RIGHT = service.AREA_RIGHT


def _require_area_rights(request: Request, change: dict) -> None:
    """``change`` is the VALIDATED change (review H1); a type without an entry in AREA_RIGHT is refused, never allowed."""
    for part in change["parts"] if change.get("type") == "changeset" else [change]:
        kind = part.get("type") or "rule"
        right = AREA_RIGHT.get(kind)
        if right is None:
            raise api_error(403, ErrorCode.PERMISSION_MISSING, permission=f"guarded_change.{kind}"[:60])
        if not permissions.has(request, right):
            raise api_error(403, ErrorCode.PERMISSION_MISSING, permission=right)


@router.post("/hosts/{host_id}/operations")
async def start_operation(host_id: uuid.UUID, payload: OperationIn, request: Request, db: AsyncSession = Depends(get_db)):
    """Start ONE guarded change on this firewall (B5.2: host-scoped, so the four-eyes duty of 1.43 applies like to every other change:
    with the duty on, the call is refused APPROVAL_REQUIRED and can be filed as a request; the approver's run of the stored call
    starts it). The profile must belong to this firewall."""
    from app.services import approval_gate
    change = service.validate_change(payload.change)      # first: rights and checks look at what would really be done
    _require_area_rights(request, change)
    host = await _host(db, host_id)
    if payload.level == "basic":
        if payload.profile_id is not None:
            raise service.bad("Basisschutz hat kein Prüfprofil")
        prof = service.BasicProtection(host.id, service.basic_window(payload.window_seconds))
    else:
        if payload.profile_id is None:
            raise service.bad("Mit Tests braucht es ein Prüfprofil")
        prof = await db.get(GuardedChangeProfile, payload.profile_id)
        if prof is None or prof.host_id != host.id:
            raise api_error(404, ErrorCode.GUARDED_CHANGE_NOT_FOUND)
    source = None
    # a repeated request (same key) gets its operation back from create_operation: it must not depend on reading the firewall again
    read_live = await service._by_key(db, payload.request_key) is None      # noqa: SLF001
    if payload.source_rule_id is None:
        await _refuse_managed_changes(db, host.id, change)
        if read_live:
            await rule_link.ensure_live_rules_provable([(host, change)])
    if payload.source_rule_id is not None:
        # deploying an OPNexus rule is a rule deploy too: policy.deploy, and exactly the change OPNexus builds now
        source = await _rule_source(db, request, host, payload.source_rule_id, payload.change or {}, payload.source_rule_action, read_live=read_live)
        await _add_deploy_comment(db, [source], payload.comment)      # before a request is filed and before anything is staged
    await service.require_experimental(db, [change])              # before a request for something switched off is filed
    await approval_gate.enforce("guarded_change.start", db, host, payload=payload)
    op = await service.create_operation(db, profile=prof, change=payload.change, actor=await _actor(request, db),
                                        request_key=payload.request_key, source=source)
    return _op_read(op, full=True)


async def _rule_source(db, request: Request, host, rule_id, change: dict, action: str = "deploy", *, read_live: bool = True) -> dict:
    """"Deploy guarded": the change must be exactly what OPNexus builds from the rule NOW for this firewall. action "remove":
    the guarded removal of the rule from this firewall (the change is the delete of the UUID OPNexus knows there)."""
    from app.models.rule import FirewallRule
    if not permissions.has(request, "policy.deploy"):
        raise api_error(403, ErrorCode.PERMISSION_MISSING, permission="policy.deploy")
    rule = await db.get(FirewallRule, rule_id)
    if rule is None:
        raise api_error(404, ErrorCode.GUARDED_CHANGE_NOT_FOUND)
    if action == "remove":
        built = await rule_link.change_for_removal(db, rule, host)
        if built["unsupported"]:
            raise service.bad(rule_link.HYBRID_REMOVE_TEXT)
        if built["normal_deploy_open"]:
            raise service.bad("Für diese Regel läuft auf dieser Firewall noch ein normales Deployment (Bestätigung oder Rücknahme offen)")
        if built["change"] is None:
            raise service.bad("Diese Regel ist auf dieser Firewall nicht bereitgestellt: es gibt nichts zu entfernen")
        if not rule_link.same_change(change, built["change"]):
            raise service.bad("Die Regel wurde seit dem Öffnen geändert. Bitte neu laden und erneut starten.")
        return {"kind": "rule", "rule_id": str(rule.id), "name": rule.description[:120], "action": "remove"}
    seq = str(((change or {}).get("rule") or {}).get("sequence") or "") or None
    built = await rule_link.change_for_rule(db, rule, host, seq)
    if built["unsupported"]:
        raise service.bad(rule_link.HYBRID_TEXT)
    if built["normal_deploy_open"]:
        raise service.bad("Für diese Regel läuft auf dieser Firewall noch ein normales Deployment (Bestätigung oder Rücknahme offen)")
    if not rule_link.same_change(change, built["change"]):
        raise service.bad("Die Regel wurde seit dem Öffnen geändert. Bitte neu laden und erneut starten.")
    if read_live:
        await rule_link.ensure_live_rules_provable([(host, built["change"])])    # changed to IPv4+IPv6 by hand on the firewall
    await rule_link.ensure_may_deploy(db, rule, host)          # at the start, for every step of a rollout; again under the slot
    managed = {} if built["categories"] is None else {"categories": built["categories"]}
    return {"kind": "rule", "rule_id": str(rule.id), "name": rule.description[:120], **managed}


async def _add_deploy_comment(db, sources: list[dict], comment: str | None) -> None:
    """A guarded rule deploy is a rule deploy: the same comment duty (checked_deploy), and the comment travels with the source of
    the operation to the deployment entry of the audit trail. A guarded removal has none, like the normal removal."""
    from app.services import checked_deploy
    deploys = [s for s in sources if s.get("action") != "remove"]
    if not deploys:
        return
    comment = await checked_deploy.checked_comment(db, comment)
    if comment:
        for source in deploys:
            source["comment"] = comment


async def _step_host_id(db, step: dict) -> uuid.UUID | None:
    """The firewall of a requested rollout step: named by a basic step, else the one of its test profile."""
    try:
        if step.get("level") == "basic":
            return uuid.UUID(str(step.get("host_id")))
        prof = await db.get(GuardedChangeProfile, uuid.UUID(str(step.get("profile_id"))))
    except ValueError:
        return None
    return None if prof is None else prof.host_id


async def _checked_step(db, request: Request, step: dict) -> dict:
    """A rollout step: a direct change (not on a rule OPNexus manages) or the guarded deploy of an OPNexus rule. Reads no rule list: the
    caller looks at all steps together (rule_link.ensure_live_rules_provable)."""
    step.pop("source", None)                          # only the server sets it
    host_id = await _step_host_id(db, step)
    if host_id is None:
        return step                                   # create_rollout names the unknown profile or firewall
    host = await _host(db, host_id)
    rid = step.pop("source_rule_id", None)
    action = "remove" if step.pop("source_rule_action", None) == "remove" else "deploy"
    if rid:
        try:
            rid = uuid.UUID(str(rid))
        except ValueError:
            raise service.bad("source_rule_id ist keine UUID") from None
        step["source"] = await _rule_source(db, request, host, rid, step.get("change") or {}, action, read_live=False)
    else:
        await _refuse_managed_changes(db, host.id, service.validate_change(step.get("change") or {}))
    return step


@router.get("/hosts/{host_id}/rules/{rule_id}/change")
async def rule_change(host_id: uuid.UUID, rule_id: uuid.UUID, request: Request, sequence: str | None = None,
                      db: AsyncSession = Depends(get_db)):
    """"Deploy guarded": the Guarded Change change for this OPNexus rule on this firewall - exactly what the normal deploy would
    write there (variables resolved; set on the known UUID, else add) - and what OPNexus knows of it there. Read-only;
    shows an OPNexus rule, so it needs policy.read on top of guarded_change.read."""
    from app.models.rule import FirewallRule
    if not permissions.has(request, "policy.read"):
        raise api_error(403, ErrorCode.PERMISSION_MISSING, permission="policy.read")
    host = await _host(db, host_id)
    rule = await db.get(FirewallRule, rule_id)
    if rule is None:
        raise api_error(404, ErrorCode.GUARDED_CHANGE_NOT_FOUND)
    if sequence is not None and not re.match(r"^\d{1,6}$", sequence):
        raise service.bad("sequence: eine Zahl")
    return await rule_link.change_for_rule(db, rule, host, sequence or None)


@router.get("/hosts/{host_id}/rules/{rule_id}/removal-change")
async def rule_removal_change(host_id: uuid.UUID, rule_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    """"Remove guarded": the Guarded Change change that takes this OPNexus rule off this firewall (delete of the UUID OPNexus knows
    there; `change` is null when the rule is not deployed there). Read-only; needs policy.read on top of guarded_change.read."""
    from app.models.rule import FirewallRule
    if not permissions.has(request, "policy.read"):
        raise api_error(403, ErrorCode.PERMISSION_MISSING, permission="policy.read")
    host = await _host(db, host_id)
    rule = await db.get(FirewallRule, rule_id)
    if rule is None:
        raise api_error(404, ErrorCode.GUARDED_CHANGE_NOT_FOUND)
    return await rule_link.change_for_removal(db, rule, host)


@router.get("/operations/{op_id}")
async def get_operation(op_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    from app.models.guarded_change import GuardedChangeAlert
    op = await db.get(GuardedChangeOperation, op_id)
    if op is None:
        raise api_error(404, ErrorCode.GUARDED_CHANGE_NOT_FOUND)
    rows = (await db.scalars(select(GuardedChangeAlert).where(GuardedChangeAlert.op_id == op_id)
                             .order_by(GuardedChangeAlert.received_at))).all()
    # r6: the operation's technical result stays as it was; firewall alarms are listed beside it
    return {**_op_read(op, full=True), "alerts": [_alert_read(a) for a in rows]}


@router.post("/operations/{op_id}/keep")
async def keep_operation(op_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    """"Keep" (basic protection): the person says the change stays. The engine proves the access over a new connection and
    only then confirms. Same rights as starting that change."""
    op = await _op_for_update(db, op_id)
    _require_area_rights(request, op.change)
    return _op_read(await _guarded(service.request_keep(db, op, await _actor(request, db))), full=True)


@router.post("/operations/{op_id}/abort")
async def abort_operation(op_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    op = await db.get(GuardedChangeOperation, op_id, with_for_update=True)
    if op is None:
        raise api_error(404, ErrorCode.GUARDED_CHANGE_NOT_FOUND)
    return _op_read(await _guarded(service.request_abort(db, op, await _actor(request, db))), full=True)


async def _guarded(coro):
    """A user action that raced an engine step (or another user action) on the same operation: the version-checked
    commit fails and nothing of this request is stored (r5, review F1)."""
    try:
        return await coro
    except StaleDataError:
        raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID,
                        detail="Der Vorgang wurde gerade von anderer Stelle geändert. Bitte neu laden und erneut versuchen.")


async def _op_for_update(db, op_id):
    op = await db.get(GuardedChangeOperation, op_id, with_for_update=True)
    if op is None:
        raise api_error(404, ErrorCode.GUARDED_CHANGE_NOT_FOUND)
    return op


@router.post("/operations/{op_id}/acknowledge")
async def acknowledge_operation(op_id: uuid.UUID, payload: NoteIn, request: Request, db: AsyncSession = Depends(get_db)):
    """Kenntnisnahme only: records who saw it. The write lock and every state stay as they are."""
    op = await _op_for_update(db, op_id)
    return _op_read(await _guarded(service.acknowledge(db, op, await _actor(request, db), payload.note)), full=True)


@router.post("/operations/{op_id}/resolve")
async def resolve_operation(op_id: uuid.UUID, payload: NoteIn, request: Request, db: AsyncSession = Depends(get_db)):
    """Manual resolution, verified by the firewall. Releases the lock only when verified."""
    op = await _op_for_update(db, op_id)
    result = await _guarded(service.resolve(db, op, await _actor(request, db), payload.note))
    return {"verified": result["verified"], "reason": result.get("reason"), "operation": _op_read(result["operation"], full=True)}


@router.post("/operations/{op_id}/release-unverified")
async def release_unverified(op_id: uuid.UUID, payload: NoteIn, request: Request, db: AsyncSession = Depends(get_db)):
    """Admin: release WITHOUT proof (two steps, see service.release_unverified). Never shown as resolved."""
    op = await _op_for_update(db, op_id)
    return _op_read(await _guarded(service.release_unverified(db, op, await _actor(request, db), payload.note)), full=True)


def _alert_read(a) -> dict:
    return {"id": a.id, "host_id": a.host_id, "host_name": a.host_name, "fw_alert_id": a.fw_alert_id, "stream": a.stream,
            "seq": a.seq, "op_id": a.op_id, "alert": a.alert, "detail": a.detail, "fw_time": a.fw_time,
            "received_at": a.received_at, "phase": a.phase, "op_state_at_receipt": a.op_state_at_receipt,
            "op_outcome_at_receipt": a.op_outcome_at_receipt, "blocks": a.blocks, "reason": a.reason,
            "cleared_at": a.cleared_at, "cleared_by": a.cleared_by, "clear_note": a.clear_note,
            "clear_detail": a.clear_detail, "acknowledged_at": a.acknowledged_at, "acknowledged_by": a.acknowledged_by,
            "ack_note": a.ack_note}


@router.get("/alerts")
async def list_alerts(host_id: uuid.UUID | None = None, op_id: uuid.UUID | None = None, open_only: bool = False,
                      db: AsyncSession = Depends(get_db)):
    from app.models.guarded_change import GuardedChangeAlert
    q = select(GuardedChangeAlert).order_by(GuardedChangeAlert.received_at.desc()).limit(500)
    if host_id:
        q = q.where(GuardedChangeAlert.host_id == host_id)
    if op_id:
        q = q.where(GuardedChangeAlert.op_id == op_id)
    if open_only:
        q = q.where(((GuardedChangeAlert.blocks.is_(True)) & (GuardedChangeAlert.cleared_at.is_(None)))
                    | ((GuardedChangeAlert.blocks.is_(False)) & (GuardedChangeAlert.acknowledged_at.is_(None))))
    return [_alert_read(a) for a in (await db.scalars(q)).all()]


async def _alert_for_update(db, alert_id):
    from app.models.guarded_change import GuardedChangeAlert
    a = await db.get(GuardedChangeAlert, alert_id, with_for_update=True)
    if a is None:
        raise api_error(404, ErrorCode.GUARDED_CHANGE_NOT_FOUND)
    return a


@router.post("/alerts/{alert_id}/verify")
async def verify_alert(alert_id: uuid.UUID, payload: NoteIn, request: Request, db: AsyncSession = Depends(get_db)):
    """The firewall verifies the protection state again (read-only on the firewall). Only a verified state clears."""
    from app.services.guarded_change import alerts as alerts_service
    a = await _alert_for_update(db, alert_id)
    r = await alerts_service.verify_and_clear(db, a, await _actor(request, db), payload.note)
    return {**{k: v for k, v in r.items() if k != "firewall"}, "firewall": r.get("firewall"), "alert": _alert_read(a)}


@router.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(alert_id: uuid.UUID, payload: NoteIn, request: Request, db: AsyncSession = Depends(get_db)):
    from app.services.guarded_change import alerts as alerts_service
    a = await _alert_for_update(db, alert_id)
    return _alert_read(await alerts_service.acknowledge(db, a, await _actor(request, db), payload.note))


@router.get("/locks")
async def locks(db: AsyncSession = Depends(get_db)):
    from app.models.guarded_change import GuardedChangeAlert
    rows = (await db.scalars(select(GuardedChangeOperation).where(GuardedChangeOperation.holds_lock))).all()
    out = [{"kind": "operation", "host_id": o.host_id, "host_name": o.host_name, "op_id": o.id, "state": o.state,
            "outcome": o.outcome, "overdue_since": o.overdue_since, "acknowledged_by": o.acknowledged_by} for o in rows]
    # r7 (review R6R-09): blocking alarms hold the lock as well - they are listed, with what clears them
    alarms = (await db.scalars(select(GuardedChangeAlert).where(
        GuardedChangeAlert.host_id.is_not(None), GuardedChangeAlert.blocks.is_(True), GuardedChangeAlert.cleared_at.is_(None))
        .order_by(GuardedChangeAlert.received_at))).all()
    out += [{"kind": "alarm", "host_id": a.host_id, "host_name": a.host_name, "alert_id": a.id, "op_id": a.op_id,
             "alert": a.alert, "phase": a.phase, "state": "late_alarm", "received_at": a.received_at} for a in alarms]
    return out


# ------------------------------------------------------------------ rollouts

def _rollout_read(r: GuardedChangeRollout) -> dict:
    steps = [dict(st, change=service.redact_change(st.get("change"))) if isinstance(st, dict) else st for st in (r.steps or [])]
    return {"id": r.id, "name": r.name, "mode": getattr(r, "mode", "sequential"), "steps": steps, "current": r.current, "status": r.status,
            "stop_reason": r.stop_reason, "created_by": r.created_by, "created_at": r.created_at, "finished_at": r.finished_at}


@router.post("/rollouts")
async def start_rollout(payload: RolloutIn, request: Request, db: AsyncSession = Depends(get_db)):
    from app.services import approval_gate
    for step in payload.steps or []:
        _require_area_rights(request, service.validate_change((step or {}).get("change") or {}))
    if not 1 <= len(payload.steps) <= 20:          # both limits before any firewall is read (create_rollout says the same)
        raise service.bad("1 bis 20 Schritte")
    if payload.mode == "linked" and not 2 <= len(payload.steps) <= 4:
        raise service.bad("Ein verbundener Vorgang hat 2 bis 4 Firewalls")
    # as in start_operation: a repeated request (the key is on the first operation of the rollout) gets its rollout back without reading
    read_live = await service._by_key(db, f"{payload.request_key}:0" if payload.request_key else None) is None      # noqa: SLF001
    steps = [await _checked_step(db, request, dict(step or {})) for step in payload.steps]
    await _add_deploy_comment(db, [s["source"] for s in steps if s.get("source")], payload.comment)
    hosts = {}
    for step in payload.steps or []:
        host_id = await _step_host_id(db, step or {})
        if host_id is not None and host_id not in hosts:
            hosts[host_id] = await db.get(OpnsenseHost, host_id)
    await approval_gate.require_free("guarded_change.rollout", db, [h for h in hosts.values() if h is not None])   # B5.2: not one request; steps one by one
    if read_live:          # no rule a step sets is IPv4+IPv6 on its firewall now; each firewall is read once, side by side
        checks = []
        for step in steps:
            host = hosts.get(await _step_host_id(db, step))
            if host is not None:
                checks.append((host, service.validate_change(step.get("change") or {})))
        await rule_link.ensure_live_rules_provable(checks)
    if payload.delete_rule_after is not None:
        steps = await _prepare_rule_delete(db, request, payload.delete_rule_after, steps)
    ro = await service.create_rollout(db, name=payload.name, steps=steps, actor=await _actor(request, db),
                                      request_key=payload.request_key, mode=payload.mode, auto_keep=payload.auto_keep)
    return _rollout_read(ro)


async def _prepare_rule_delete(db, request: Request, rule_id: uuid.UUID, steps: list[dict]) -> list[dict]:
    """"Delete guarded": every step takes THE rule off its firewall (checked by _rule_source), the steps cover every firewall the rule
    is deployed to, and deleting the rule is no approval case for them (the deletion happens by itself after the last confirmation).
    The steps then carry `delete_rule`: the engine deletes the rule once no deployment is left."""
    from app.models.rule import FirewallRule
    from app.models.rule_deployment import RuleDeployment
    from app.services import approval_gate
    rule = await db.get(FirewallRule, rule_id)
    if rule is None:
        raise api_error(404, ErrorCode.GUARDED_CHANGE_NOT_FOUND)
    if not permissions.has(request, "policy.deploy"):
        raise api_error(403, ErrorCode.PERMISSION_MISSING, permission="policy.deploy")
    for st in steps:
        src = st.get("source") or {}
        if src.get("kind") != "rule" or src.get("action") != "remove" or src.get("rule_id") != str(rule_id):
            raise service.bad("Geschützt löschen: jeder Schritt muss genau diese Regel von einer Firewall entfernen")
    deps = (await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == rule_id))).all()
    hosts = []
    for d in deps:
        host = await db.get(OpnsenseHost, d.host_id)
        if host is not None:
            hosts.append(host)
    await approval_gate.require_free("rules.delete", db, hosts)
    step_hosts = set()
    for st in steps:
        host_id = await _step_host_id(db, st)
        if host_id is not None:
            step_hosts.add(host_id)
    missing = [d for d in deps if d.host_id not in step_hosts]
    if missing:
        names = ", ".join(sorted(h.name for h in hosts if h.id in {d.host_id for d in missing}))
        raise service.bad(f"Die Regel ist auch auf {names} bereitgestellt: dort läuft kein Schritt. Erst dort entfernen oder normal löschen")
    for st in steps:
        st["source"] = {**st["source"], "delete_rule": True}
    return steps


@router.get("/rollouts")
async def list_rollouts(db: AsyncSession = Depends(get_db)):
    rows = (await db.scalars(select(GuardedChangeRollout).order_by(GuardedChangeRollout.created_at.desc()).limit(50))).all()
    return [_rollout_read(r) for r in rows]
