import asyncio
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from app.errors import ErrorCode, api_error
from app.database import get_db
from app.models import OpnsenseHost
from app.models.host_operation import HostOperation
from app.models.preferences import UserPreferences
from app.services import opnsense_client as client, audit_service, backup_store, carp_maintenance_window_service, snapshot_service, firmware_log_service, firmware_checklist_service, firmware_check_registry, firmware_read_cache
from app.services import host_maintenance_service
from app.services.host_maintenance_service import inspect_host, inspect_carp_switch, fingerprint, peers, ACTIVE
from app.services.policy_service import policy_lock

router = APIRouter(prefix="/hosts/{host_id}/maintenance", tags=["host-maintenance"])
# The log of the last firmware updates, one line per firewall (1.47, B-8). Reads OPNexus' own database only.
fleet_router = APIRouter(prefix="/firmware-audit", tags=["host-maintenance"])

CARP_ACTIONS = ('carp_enter', 'carp_leave')
# A hand confirmation needs this long after the request (acknowledge/cancel), the self-confirmation waits it out as well.
CARP_MIN_WAIT = host_maintenance_service.CARP_MIN_WAIT
# Self-confirmation of a CARP switch (1.45, H4): after the toggle, read the roles a few times, then stop. 0 attempts = off.
# Bounded on purpose (the request stays short): when the roles are not there yet, the operation stays open for the hand confirmation.
AUTO_CONFIRM_ATTEMPTS = 3
AUTO_CONFIRM_DELAY = 2.5
AUTO_CONFIRM_MESSAGE = {
    'carp_enter': 'CARP-Übergabe automatisch bestätigt: dieser Host ist BACKUP im Wartungsmodus, der Partner ist MASTER (beobachtet).',
    'carp_leave': 'CARP-Normalbetrieb automatisch bestätigt: Wartungsmodus aus, MASTER und BACKUP vorhanden (beobachtet).',
}
CARP_REQUESTED_MESSAGE = {
    'carp_enter': 'CARP-Übergabe angefordert. Prüfen, dass der Partner MASTER und dieser Host BACKUP ist.',
    'carp_leave': 'Normalen CARP-Betrieb angefordert. Rollen und Erreichbarkeit beider Hosts prüfen.',
}
HAND_CONFIRMED_MESSAGE = 'Abschluss manuell geprüft und bestätigt.'
# 1.47: the firewall took the maintenance flag, but its runtime demotion counter is 0, so it does not lower its priority and the partner cannot take over.
NOT_EFFECTIVE_MESSAGE = ('CARP-Übergabe nicht wirksam: Der Wartungsmodus ist gesetzt, aber der Demotion-Zähler dieser Firewall ist 0. '
                         'Sie senkt ihre Priorität nicht, der Partner übernimmt deshalb nicht. Den Wartungsmodus mit „CARP-Normalbetrieb herstellen“ beenden und die Übergabe wiederholen.')
DIAGNOSIS_NOT_EFFECTIVE = 'carp_handover_not_effective'      # sent with the operation so the interface shows the message as a warning, not as the plain "still open" line
# 1.47: "Restore CARP normal operation" closes the open handover of the same firewall (typically one that did not take effect) so that no second state lingers.
SUPERSEDED_MESSAGE = 'Durch „CARP-Normalbetrieb herstellen“ beendet: Der Wartungsmodus dieser Firewall wurde wieder ausgeschaltet. Kein bestätigter Abschluss der Übergabe.'
# Late review M2: the toggle was answered after the row had been closed by hand. The firewall IS in maintenance mode then, so the auto-revert the operator asked for still starts.
LATE_TOGGLE_MESSAGE = 'Die Übergabe wirkte nach dem Schließen von Hand: Die Firewall ist im Wartungsmodus. Die gewünschte automatische Rückschaltung läuft trotzdem.'
CANCELLED_PREFIX = 'Manuell abgebrochen, kein bestätigter Abschluss. Grund: '
UNCLEAR_PREFIX, UNCLEAR_SUFFIX = 'CARP-Ausgang unklar: ', '. Nicht erneut klicken; Rollen zuerst prüfen.'

# F-L2: the stored text of an operation is the German source text (the web interface translates it with serverMessages.ts, the audit trail keeps it).
# The API answer follows the language the account saved ('en'; anything else keeps the source text). Same English wording as serverMessages.ts.
MESSAGE_EN = {
    AUTO_CONFIRM_MESSAGE['carp_enter']: 'CARP handover confirmed automatically: this host is BACKUP in maintenance mode, the partner is MASTER (observed).',
    AUTO_CONFIRM_MESSAGE['carp_leave']: 'CARP normal operation confirmed automatically: maintenance mode off, MASTER and BACKUP present (observed).',
    CARP_REQUESTED_MESSAGE['carp_enter']: 'CARP handover requested. Check that the partner is MASTER and this host is BACKUP.',
    CARP_REQUESTED_MESSAGE['carp_leave']: 'Normal CARP operation requested. Check the roles and reachability of both hosts.',
    HAND_CONFIRMED_MESSAGE: 'Completion manually verified and confirmed.',
    LATE_TOGGLE_MESSAGE: 'The handover took effect after it was closed by hand: the firewall is in maintenance mode. The automatic switch-back you asked for still runs.',
    SUPERSEDED_MESSAGE: 'Ended by "Restore CARP normal operation": maintenance mode of this firewall was switched off again. The handover was not confirmed as completed.',
    NOT_EFFECTIVE_MESSAGE: 'CARP handover not effective: maintenance mode is set, but the demotion counter of this firewall is 0. It does not lower its priority, so the partner does not take over. End maintenance mode with "Restore CARP normal operation" and repeat the handover.',
}


async def _sleep(seconds: float):
    await asyncio.sleep(seconds)

class Preview(BaseModel):
    action: Literal['reboot','update','major_update','firmware_rollback']

class Execute(BaseModel):
    preview_id: uuid.UUID
    confirm_name: str = Field(min_length=1, max_length=120)
    acknowledge_downtime: Literal[True]
    # carp_enter only: optional auto-revert timer (see
    # carp_maintenance_window_service) — ignored for every other action.
    auto_revert_minutes: int | None = Field(default=None, ge=1, le=1440)

class Acknowledge(BaseModel):
    confirm_name: str = Field(min_length=1, max_length=120)

class Cancel(BaseModel):
    confirm_name: str = Field(min_length=1, max_length=120)
    reason: str = Field(min_length=3, max_length=500)

async def host_or_404(db, host_id):
    h=await db.get(OpnsenseHost,host_id)
    if not h: raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return h

def localized_message(message, language):
    """The text of an operation in the language of the account: English for 'en' (the messages of the CARP handover and the hand confirmation), else the source text."""
    if language!='en' or not message: return message
    if message in MESSAGE_EN: return MESSAGE_EN[message]
    if message.startswith(CANCELLED_PREFIX): return 'Manually cancelled, no confirmed completion. Reason: '+message[len(CANCELLED_PREFIX):]
    if message.startswith(UNCLEAR_PREFIX) and message.endswith(UNCLEAR_SUFFIX):
        return 'CARP outcome unclear: '+message[len(UNCLEAR_PREFIX):-len(UNCLEAR_SUFFIX)]+'. Do not click again; check the roles first.'
    return message

async def account_language(db, request):
    """'en' when the account that asks saved English in its settings, else 'de' (what every answer was before)."""
    user=getattr(request.state,'user',None)
    prefs=await db.get(UserPreferences,user.id) if user is not None else None
    return 'en' if prefs is not None and prefs.language=='en' else 'de'

def read_operation(op,language='de'):
    return {"id":op.id,"host_id":op.host_id,"action":op.action,"status":op.status,"created_at":op.created_at,"expires_at":op.expires_at,"actor":op.actor,"message":localized_message(op.message,language),
            "diagnosis":DIAGNOSIS_NOT_EFFECTIVE if op.message==NOT_EFFECTIVE_MESSAGE else None}

async def snapshot_or_502(db, host, action=None):
    try:
        state=await inspect_host(db,host)
        if action=='firmware_rollback':
            # Read only for this action, so every other preview/status keeps its exact set of firewall calls.
            rollback=await snapshot_service.rollback_state(host)
            rollback['changes_since']=await _changes_since(db,host,rollback.get('target'))
            state['rollback']=rollback
            state['actions']['firmware_rollback']=state['actions']['reboot']+(
                [] if rollback['supported'] else ['Die Firewall hat keine ZFS-Snapshots (Boot-Environments).'])+(
                [] if rollback.get('target') else ['Kein Rückweg-Punkt vorhanden: OPNexus legt ihn vor jedem Firmware-Update an.'])
        return state
    except client.OpnsenseAPIError as exc: raise api_error(502, ErrorCode.UPSTREAM_REQUEST_FAILED) from exc


async def _changes_since(db, host, target):
    """OPNexus' own pushes to this host after the rollback point: going back removes them from the firewall."""
    if not target:
        return []
    since=_point_time(target)
    if since is None:
        return []
    out=[]
    for kind,model in _DEPLOYMENT_MODELS():
        rows=(await db.scalars(select(model).where(model.host_id==host.id, model.deployed_at>since))).all()
        out+=[{'kind':kind,'status':r.status,'deployed_at':r.deployed_at.isoformat()} for r in rows]
    return sorted(out,key=lambda r:r['deployed_at'])[:50]


def _point_time(target):
    try:
        return datetime.strptime(target['stamp'],'%Y%m%d-%H%M%S').replace(tzinfo=timezone.utc)
    except (KeyError, TypeError, ValueError):
        return None


def _DEPLOYMENT_MODELS():
    from app.models.fw_account import FwAccountDeployment, FwGroupDeployment
    from app.models import (AliasDeployment, CategoryDeployment, NptDeployment, OneToOneDeployment, OutboundNatDeployment, PolicyHierarchyRuleDeployment,
                            PortForwardDeployment, RuleDeployment)
    from app.models.ids_profile import IdsProfileDeployment
    from app.models.ipsec_tunnel_deployment import IpsecTunnelDeployment
    from app.models.openvpn_instance_deployment import OpenVpnInstanceDeployment
    from app.models.wireguard_tunnel_deployment import WireguardTunnelDeployment
    return (('rule',RuleDeployment),('alias',AliasDeployment),('port_forward',PortForwardDeployment),
            ('one_to_one',OneToOneDeployment),('npt',NptDeployment),('category',CategoryDeployment),('fw_group',FwGroupDeployment),('fw_account',FwAccountDeployment),('outbound_nat',OutboundNatDeployment),('policy_hierarchy',PolicyHierarchyRuleDeployment),
            ('ipsec_tunnel',IpsecTunnelDeployment),('openvpn_instance',OpenVpnInstanceDeployment),('wireguard_tunnel',WireguardTunnelDeployment),('ids_profile',IdsProfileDeployment))


async def _mark_rolled_back(db, host, target):
    """After going back, what OPNexus pushed since the point is no longer on the firewall. A redeploy with an unchanged
    payload only re-affirms (writes nothing), so the remembered payload is cleared and the row marked: the next deploy
    really writes, and the UI shows the object as not in sync."""
    since=_point_time(target)
    if since is None:
        return 0
    count=0
    note=f"Firmware-Rückweg auf {target['name']}: Stand auf der Firewall unklar. Live-Stand prüfen und neu ausrollen."
    for _kind,model in _DEPLOYMENT_MODELS():
        for row in (await db.scalars(select(model).where(model.host_id==host.id, model.deployed_at>since))).all():
            row.status='error'; row.message=note[:500]; row.last_payload=None
            if hasattr(model,'revert_deadline'): row.revert_deadline=None
            count+=1
    return count

async def carp_snapshot_or_502(db, host):
    try: return await inspect_carp_switch(db,host)
    except client.OpnsenseAPIError as exc: raise api_error(502, ErrorCode.UPSTREAM_REQUEST_FAILED) from exc


def _roles_confirm(action, state, host):
    """Whether the roles OBSERVED in `state` (inspect_carp_switch) prove a CARP switch: None = proven, otherwise the ErrorCode that
    says what is missing. carp_enter: maintenance mode on, this host BACKUP, an online partner MASTER. carp_leave: maintenance
    mode off, an online MASTER and an online BACKUP. Used by the hand confirmation and by the self-confirmation: a role that was
    not observed is never assumed."""
    peers_=state['peers']
    current=next((p for p in peers_ if p['id']==str(host.id)),{})
    others=[p for p in peers_ if p['id']!=str(host.id)]
    if action=='carp_enter':
        if not (state['carp_maintenance_mode'] and current.get('carp_status')=='BACKUP' and any(p['status']=='online' and p['carp_status']=='MASTER' for p in others)):
            return ErrorCode.ROLLENWECHSEL_NOCH_NICHT_BESTAETIGT_DIESER_HOST_MUSS_IM_4676309B
        return None
    healthy_roles=any(p['status']=='online' and p['carp_status']=='MASTER' for p in peers_) and any(p['status']=='online' and p['carp_status']=='BACKUP' for p in peers_)
    if not (not state['carp_maintenance_mode'] and healthy_roles):
        return ErrorCode.NORMALBETRIEB_NOCH_NICHT_BESTAETIGT_WARTUNGSMODUS_MUSS_AUS_UND_8AF9290B
    return None


async def _supersede_open_handovers(db, host, leave_op):
    """The restore took effect (maintenance mode toggled off): an open handover of this firewall can never be confirmed any more. Close it as cancelled with a
    note, so the host does not carry two states (restored, but a handover still "open"). Called after the toggle was accepted, before the commit of `leave_op`."""
    candidates=(await db.scalars(select(HostOperation).where(HostOperation.host_id==host.id,HostOperation.action=='carp_enter',HostOperation.status.in_(ACTIVE),HostOperation.id!=leave_op.id))).all()
    now=datetime.now(timezone.utc)
    open_ops=[op for op in candidates if host_maintenance_service.supersedable_handover(op,host.id,now)]   # not one whose toggle is still in flight (RV2-4)
    for old in open_ops:
        old.status='cancelled';old.message=SUPERSEDED_MESSAGE
    return [str(old.id) for old in open_ops]

async def _finish_toggle(db, op, status, message):
    """Compare-and-set: the row leaves `starting` only if it still is `starting` (somebody may have cancelled it while the toggle was in flight; that must not be
    overwritten). True when this call moved it; otherwise the row is re-read as it is now and the toggle's outcome is only recorded in the audit trail."""
    moved=await db.execute(update(HostOperation).where(HostOperation.id==op.id,HostOperation.status=='starting').values(status=status,message=message).returning(HostOperation.id))
    won=moved.first() is not None
    await db.commit()
    await db.refresh(op)
    return won

async def _audit_superseded(host, leave_op, superseded):
    for old_id in superseded:
        await audit_service.persist(kind='host',action='carp_enter',status='cancelled',host_id=str(host.id),host_name=host.name,entity_id=old_id,message=SUPERSEDED_MESSAGE,details={'superseded_by':str(leave_op.id)})

async def _auto_confirm_carp(db, host, op):
    """Close a CARP switch that has just been requested, when (and only when) the roles read back prove it (1.45, H4). Waits the
    minimum time of the hand confirmation, then reads a few times (bounded). Returns whether it closed; anything else leaves the
    operation 'submitted' for the hand confirmation. Never replays the toggle, never raises."""
    for attempt in range(AUTO_CONFIRM_ATTEMPTS):
        if attempt==0:
            started=op.started_at
            pause=CARP_MIN_WAIT-(datetime.now(timezone.utc)-started).total_seconds() if started else 0
        else:
            pause=AUTO_CONFIRM_DELAY
        if pause>0: await _sleep(pause)
        await db.refresh(op)
        if op.status!='submitted': return False   # someone closed or cancelled it meanwhile
        try: state=await carp_snapshot_or_502(db,host)
        except HTTPException: continue
        if _roles_confirm(op.action,state,host) is None:
            op.status='acknowledged';op.message=AUTO_CONFIRM_MESSAGE[op.action]
            await db.commit()
            await audit_service.persist(kind='host',action=op.action,status='acknowledged',host_id=str(host.id),host_name=host.name,entity_id=str(op.id),message=op.message,details={'observed_roles':state['peers'],'automatic':True})
            return True
    # Not proven. For a handover: say so when the firewall holds the flag but its priority was not lowered (demotion 0).
    if op.action=='carp_enter':
        try: state=await carp_snapshot_or_502(db,host)
        except HTTPException: return False
        try: demotion=int(str(state.get('carp_demotion')).strip())
        except (TypeError, ValueError): demotion=None
        if state.get('carp_maintenance_mode') is True and demotion==0:
            op.message=NOT_EFFECTIVE_MESSAGE
            await db.commit()
            await audit_service.persist(kind='host',action=op.action,status=op.status,host_id=str(host.id),host_name=host.name,entity_id=str(op.id),message=op.message,details={'observed_roles':state['peers'],'carp_demotion':0})
    return False

@router.get('')
async def status(host_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    host=await host_or_404(db,host_id)
    language=await account_language(db,request)
    operations=(await db.scalars(select(HostOperation).where(HostOperation.host_id==host.id, HostOperation.status!='preview').order_by(HostOperation.created_at.desc()).limit(20))).all()
    # Keep operation records visible while the firewall is rebooting/offline.
    try: state=await inspect_host(db,host,cached_reads=True); error=None
    except client.OpnsenseAPIError as exc: state=None; error=str(exc)
    return {"state":state,"error":error,"operations":[read_operation(o,language) for o in operations],"check":await _check_info(db,host,state)}

async def _check_info(db,host,state):
    """What the Update Center needs to decide on its automatic check (RV19 F-U1): when OPNexus last asked this firewall for an update check, and whether the firewall is
    busy with one (``check``: under way, ``stale_check``: hung for more than 10 minutes, ``job``: busy with something else, None: ready or not readable)."""
    busy=None
    if state is not None and state.get('running')!='ready':
        busy=firmware_check_registry.classify_busy(host.id,await firmware_check_registry.has_real_job(db,host.id))
    return {"requested_at":firmware_check_registry.requested_at_iso(host.id),"busy":busy}

@router.post('/preview')
async def preview(host_id: uuid.UUID, payload: Preview, request: Request, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    host=await host_or_404(db,host_id)
    state=await snapshot_or_502(db,host,payload.action)
    if state['actions'][payload.action]: raise api_error(409, ErrorCode.ACTION_NOT_ALLOWED, reason=' '.join(state['actions'][payload.action]))
    op=HostOperation(host_id=host.id,host_name=host.name,actor=request.state.user.username,action=payload.action,
                     expires_at=datetime.now(timezone.utc)+timedelta(minutes=5),fingerprint=fingerprint(state),snapshot=state)
    db.add(op);await db.commit()
    return {"preview_id":op.id,"expires_at":op.expires_at,"action":op.action,"state":state}

@router.post('/execute')
async def execute(host_id: uuid.UUID, payload: Execute, request: Request, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    host=await host_or_404(db,host_id)
    op=await db.get(HostOperation,payload.preview_id)
    if not op or op.host_id!=host_id or op.actor!=request.state.user.username: raise api_error(404, ErrorCode.WARTUNGSVORSCHAU_NICHT_GEFUNDEN)
    if op.status!='preview' or op.expires_at <= datetime.now(timezone.utc): raise api_error(409, ErrorCode.VORSCHAU_ABGELAUFEN_ODER_BEREITS_VERWENDET)
    if payload.confirm_name != host.name: raise api_error(409, ErrorCode.HOSTNAMEN_EXAKT_EINGEBEN)
    if op.action not in ('reboot','update','major_update','firmware_rollback'): raise api_error(404, ErrorCode.WARTUNGSVORSCHAU_NICHT_GEFUNDEN)
    state=await snapshot_or_502(db,host,op.action)
    if state['actions'][op.action]: raise api_error(409, ErrorCode.ACTION_NOT_ALLOWED, reason=' '.join(state['actions'][op.action]))
    if fingerprint(state)!=op.fingerprint: raise api_error(409, ErrorCode.HOSTZUSTAND_WURDE_VERAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    # Consume durably BEFORE the remote request. A timeout is ambiguous, and
    # replaying a reboot/update automatically could interrupt recovery.
    op.status='starting'; op.started_at=datetime.now(timezone.utc); await db.commit()
    await audit_service.persist(kind='host',action=op.action,status='requested',host_id=str(host.id),host_name=host.name,entity_id=str(op.id),details={'snapshot':state})
    if op.action in ('update','major_update'):
        # Way back first (1.32, B5): a boot environment of the running system. Fail closed: no point, no update.
        try:
            point=await snapshot_service.create_rollback_point(host,state.get('version'))
        except client.OpnsenseAPIError as exc:
            op.status='cancelled';op.message='Rückweg-Punkt (Boot-Environment) nicht angelegt: '+str(exc)[:500]+'. Update nicht gestartet.'
            await db.commit()
            await audit_service.persist(kind='host',action=op.action,status='cancelled',host_id=str(host.id),host_name=host.name,entity_id=str(op.id),message=op.message,details={})
            return read_operation(op)
        op.snapshot={**op.snapshot,'rollback_point':point}
        await db.commit()
    if op.action=='firmware_rollback':
        # Going back discards every change on the firewall since the point: keep a copy of the current config first.
        # Fail closed, like the backup before an update.
        try:
            backup_store.save_snapshot(host.id, await client.download_backup(host))
        except client.OpnsenseAPIError as exc:
            op.status='cancelled';op.message='Sicherung der aktuellen Konfiguration fehlgeschlagen: '+str(exc)[:500]+'. Rückweg nicht gestartet.'
            await db.commit()
            await audit_service.persist(kind='host',action=op.action,status='cancelled',host_id=str(host.id),host_name=host.name,entity_id=str(op.id),message=op.message,details={})
            return read_operation(op)
        rollback=state['rollback']
        action_fn=lambda h: snapshot_service.activate_and_reboot(h,rollback)
        done=(f"Boot-Environment {rollback['target']['name']} aktiviert, Neustart übergeben. Nach dem Start Version prüfen "
              f"(erwartet {rollback['target']['version']}) und Wartung abschließen. Alles, was seit dem Rückweg-Punkt auf der "
              "Firewall geändert wurde, ist danach nicht mehr vorhanden: zentrale Objekte über die Vorschau neu ausrollen.")
    else:
        action_fn={'reboot':client.reboot_host,'update':client.update_firmware,'major_update':client.upgrade_firmware}[op.action]
        done='An Firewall übergeben. Abschluss und Erreichbarkeit prüfen; anschließend Wartung abschließen.'
        if op.action in ('update','major_update') and not (op.snapshot or {}).get('rollback_point'):
            done+=' Kein Rückweg-Punkt: die Firewall hat keine ZFS-Snapshots.'
    if op.action in ('update','major_update'):
        # B-8: the firewall keeps only the log of its LAST firmware action; the leader loop copies it while the job runs.
        await firmware_log_service.open_run(db,host,op.action,request.state.user.username,op.id,state.get('version'))
    firmware_read_cache.invalidate(host.id, installs=True)     # the firewall changes what it reports: the next status read asks it again
    try:
        result=await action_fn(host)
        op.status='submitted';op.message=done
        if op.action=='firmware_rollback':
            marked=await _mark_rolled_back(db,host,rollback['target'])
            if marked:
                op.message+=f' {marked} Rollout(s) als unklar markiert.'
    except client.OpnsenseAPIError as exc:
        op.status='unknown';op.message='Ausgang unklar: '+str(exc)[:800]+'. Nicht automatisch wiederholen.'
        result={}
    await db.commit()
    await audit_service.persist(kind='host',action=op.action,status=op.status,host_id=str(host.id),host_name=host.name,entity_id=str(op.id),message=op.message,details={'response':result})
    return read_operation(op)

@router.post('/check-updates', status_code=202)
async def check_updates(host_id: uuid.UUID, automatic: bool = False, db: AsyncSession = Depends(get_db)):
    """Starts the update check of the firewall. Idempotent: while a check OPNexus started is still running (or was started a moment ago) the running
    state is answered instead of a second `core/firmware/check`; ``automatic=true`` (the page load of the Update Center) does not repeat a check that was started
    within the last 30 minutes. A firewall busy with anything else (update, upgrade, a check OPNexus did not start) is refused with 409 as before."""
    from app.services.host_maintenance_service import ensure_no_maintenance
    await policy_lock(db)
    host=await host_or_404(db,host_id)
    if not host.enabled: raise api_error(409, ErrorCode.HOST_IST_DEAKTIVIERT)
    await ensure_no_maintenance(db,[host])
    registry=firmware_check_registry
    seconds=registry.age(host.id)
    if automatic and seconds is not None and seconds<registry.AUTO_MIN_INTERVAL:
        return _check_answer(host.id,'recent')
    # RV23: one package query at a time per firewall, whichever code path started it. A status read of the Update Center that is still under way (started < 5 minutes
    # ago) is such a query; after a slow or hung read the automatic check does not add a second one on top (the manual click still goes through).
    if firmware_read_cache.reading(host.id) or (automatic and firmware_read_cache.backing_off(host.id)):
        return _check_answer(host.id,'running' if firmware_read_cache.reading(host.id) else 'recent')
    try:
        running=await client.get_firmware_running(host)
        if running.get('status')!='ready':
            kind=registry.classify_busy(host.id,await registry.has_real_job(db,host.id))
            if kind=='check': return _check_answer(host.id,'running')
            raise api_error(409, ErrorCode.FIRMWARE_AUFTRAG_LAEUFT_BEREITS_ODER_ZUSTAND_IST_UNBEKANNT)
        # The await above let a second request of the same click through: it finds the mark and answers with the running state.
        seconds=registry.age(host.id)
        if seconds is not None and seconds<registry.DEBOUNCE: return _check_answer(host.id,'running')
        registry.mark_started(host.id)
        try:
            return await client.check_firmware_updates(host)
        except BaseException:
            registry.forget(host.id)
            raise
    except client.OpnsenseAPIError as exc: raise api_error(502, ErrorCode.UPSTREAM_REQUEST_FAILED) from exc

def _check_answer(host_id,state):
    """What the check route answers when it did not start a new check: ``running`` (the check of OPNexus is under way) or ``recent`` (the automatic check was skipped)."""
    return {"status":state,"already_running":state=='running',"started_at":firmware_check_registry.requested_at_iso(host_id)}

@router.get('/progress')
async def progress(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host=await host_or_404(db,host_id)
    try: return await client.get_firmware_update_progress(host)
    except client.OpnsenseAPIError as exc: raise api_error(502, ErrorCode.UPSTREAM_REQUEST_FAILED) from exc

@router.get('/checklist')
async def checklist(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """The check before an update (1.47, B-8): free space, gateways, HA partner, plugin difference, restart pending, backup, way in. Read only."""
    host=await host_or_404(db,host_id)
    return await firmware_checklist_service.build(db,host)

@router.get('/firmware-runs')
async def firmware_runs(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """The last updates OPNexus started on this firewall (newest first, without the log text)."""
    host=await host_or_404(db,host_id)
    return [firmware_log_service.summary(r) for r in await firmware_log_service.runs_of_host(db,host.id)]

@router.get('/firmware-runs/{run_id}')
async def firmware_run(host_id: uuid.UUID, run_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """One of them with the stored (redacted, size-limited) log."""
    host=await host_or_404(db,host_id)
    run=await db.get(firmware_log_service.FirmwareRunLog,run_id)
    if not run or run.host_id!=host.id: raise api_error(404, ErrorCode.WARTUNGSAKTION_NICHT_GEFUNDEN)
    return firmware_log_service.detail(run)

@fleet_router.get('/latest')
async def firmware_latest(db: AsyncSession = Depends(get_db)):
    """The newest run per firewall, for the table of the Update Center (no log text)."""
    return [firmware_log_service.summary(r) for r in await firmware_log_service.latest_per_host(db)]

@router.post('/carp-preview')
async def carp_preview(host_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    host=await host_or_404(db,host_id)
    state=await carp_snapshot_or_502(db,host)
    if state['actions']['carp']: raise api_error(409, ErrorCode.ACTION_NOT_ALLOWED, reason=' '.join(state['actions']['carp']))
    op=HostOperation(host_id=host.id,host_name=host.name,actor=request.state.user.username,action=state['action'],
                     expires_at=datetime.now(timezone.utc)+timedelta(minutes=5),fingerprint=fingerprint(state),snapshot=state)
    db.add(op);await db.commit()
    return {"preview_id":op.id,"expires_at":op.expires_at,"action":op.action,"state":state}

@router.post('/carp-execute')
async def carp_execute(host_id: uuid.UUID, payload: Execute, request: Request, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    host=await host_or_404(db,host_id)
    op=await db.get(HostOperation,payload.preview_id)
    if not op or op.host_id!=host_id or op.actor!=request.state.user.username or op.action not in ('carp_enter','carp_leave'):
        raise api_error(404, ErrorCode.CARP_VORSCHAU_NICHT_GEFUNDEN)
    if op.status!='preview' or op.expires_at <= datetime.now(timezone.utc): raise api_error(409, ErrorCode.VORSCHAU_ABGELAUFEN_ODER_BEREITS_VERWENDET)
    if payload.confirm_name != host.name: raise api_error(409, ErrorCode.HOSTNAMEN_EXAKT_EINGEBEN)
    state=await carp_snapshot_or_502(db,host)
    if state['actions']['carp']: raise api_error(409, ErrorCode.ACTION_NOT_ALLOWED, reason=' '.join(state['actions']['carp']))
    if state['action']!=op.action or fingerprint(state)!=op.fingerprint: raise api_error(409, ErrorCode.CARP_ZUSTAND_WURDE_VERAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    # The OPNsense endpoint is a toggle. Consume the preview before calling it
    # and never replay after a timeout, otherwise a retry could undo the switch.
    op.status='starting';op.started_at=datetime.now(timezone.utc);await db.commit()
    await audit_service.persist(kind='host',action=op.action,status='requested',host_id=str(host.id),host_name=host.name,entity_id=str(op.id),details={'snapshot':state})
    superseded=[]
    try:
        result=await client.toggle_carp_maintenance(host)
        expected='enter_maintenance' if op.action=='carp_enter' else 'leave_maintenance'
        if result.get('action')!=expected:
            raise client.OpnsenseAPIError('CARP-Antwort passt nicht zur angeforderten Richtung')
        # The toggle was in flight with the lock released: the row may have been closed meanwhile (RV2-4). It is only moved on when it still is `starting`.
        owned=await _finish_toggle(db,op,'submitted',CARP_REQUESTED_MESSAGE[op.action])
        if op.action=='carp_enter':
            # The window belongs to the state of the firewall, not to the row: the toggle answered enter_maintenance, so the firewall IS demoted, also when somebody
            # closed the row (cancel / acknowledge) while the toggle was in flight (late review M2). The sweep reads the live flag before it switches back, so a window
            # for a firewall that has left maintenance meanwhile does nothing.
            await carp_maintenance_window_service.open_window(db,host,payload.auto_revert_minutes)
            if not owned:
                await audit_service.persist(kind='host',action=op.action,status='submitted',host_id=str(host.id),host_name=host.name,entity_id=str(op.id),message=LATE_TOGGLE_MESSAGE,details={'row_status':op.status})
        else:
            await carp_maintenance_window_service.close_windows_for_manual_leave(db,host)
            if owned: superseded=await _supersede_open_handovers(db,host,op)
    except client.OpnsenseAPIError as exc:
        await _finish_toggle(db,op,'unknown',UNCLEAR_PREFIX+str(exc)[:760]+UNCLEAR_SUFFIX);result={}
    await db.commit()
    await audit_service.persist(kind='host',action=op.action,status=op.status,host_id=str(host.id),host_name=host.name,entity_id=str(op.id),message=op.message,details={'response':result})
    await _audit_superseded(host,op,superseded)
    if op.status=='submitted': await _auto_confirm_carp(db,host,op)
    return read_operation(op,await account_language(db,request))

@router.post('/{operation_id}/acknowledge')
async def acknowledge(host_id: uuid.UUID, operation_id: uuid.UUID, payload: Acknowledge, request: Request, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    host=await host_or_404(db,host_id)
    op=await db.get(HostOperation,operation_id)
    if not op or op.host_id!=host.id: raise api_error(404, ErrorCode.WARTUNGSAKTION_NICHT_GEFUNDEN)
    if payload.confirm_name!=host.name: raise api_error(409, ErrorCode.HOSTNAMEN_EXAKT_EINGEBEN)
    if op.status not in ACTIVE: raise api_error(409, ErrorCode.KEINE_OFFENE_WARTUNGSAKTION)
    minimum_wait=CARP_MIN_WAIT if op.action in CARP_ACTIONS else 30
    if op.started_at and (datetime.now(timezone.utc)-op.started_at).total_seconds() < minimum_wait:
        raise api_error(409, ErrorCode.MAINTENANCE_WAIT_REQUIRED, seconds=minimum_wait)
    if op.action in CARP_ACTIONS:
        state=await carp_snapshot_or_502(db,host)
        missing=_roles_confirm(op.action,state,host)
        if missing is not None: raise api_error(409, missing)
    else:
        state=await snapshot_or_502(db,host)
        if state['running']!='ready' or not any(p['id']==str(host.id) and p['status']=='online' for p in state['peers']):
            raise api_error(409, ErrorCode.HOST_MUSS_ERREICHBAR_SEIN_UND_FIRMWARE_AUFTRAG_BEENDET_BCE1390B)
    op.status='acknowledged';op.message=HAND_CONFIRMED_MESSAGE
    await db.commit()
    details={'observed_roles':state['peers']} if op.action in CARP_ACTIONS else {'observed_version':state['version']}
    await audit_service.persist(kind='host',action=op.action,status='acknowledged',host_id=str(host.id),host_name=host.name,entity_id=str(op.id),message=op.message,details=details)
    return read_operation(op,await account_language(db,request))

@router.post('/{operation_id}/cancel')
async def cancel(host_id: uuid.UUID, operation_id: uuid.UUID, payload: Cancel, request: Request, db: AsyncSession = Depends(get_db)):
    """Escape hatch for an operation whose claimed target state never became
    true (e.g. OPNsense's CARP maintenance toggle accepted the request but the
    role switch itself never completed). Unlike acknowledge, this does NOT
    assert success — it only closes the record so the host/cluster stops being
    blocked, and requires a human-written reason for the audit trail."""
    await policy_lock(db)
    host=await host_or_404(db,host_id)
    op=await db.get(HostOperation,operation_id)
    if not op or op.host_id!=host.id: raise api_error(404, ErrorCode.WARTUNGSAKTION_NICHT_GEFUNDEN)
    if payload.confirm_name!=host.name: raise api_error(409, ErrorCode.HOSTNAMEN_EXAKT_EINGEBEN)
    if op.status not in ACTIVE: raise api_error(409, ErrorCode.KEINE_OFFENE_WARTUNGSAKTION)
    minimum_wait=CARP_MIN_WAIT if op.action in CARP_ACTIONS else 30
    if op.started_at and (datetime.now(timezone.utc)-op.started_at).total_seconds() < minimum_wait:
        raise api_error(409, ErrorCode.MAINTENANCE_WAIT_REQUIRED, seconds=minimum_wait)
    op.status='cancelled';op.message=CANCELLED_PREFIX+payload.reason.strip()[:400]
    await db.commit()
    await audit_service.persist(kind='host',action=op.action,status='cancelled',host_id=str(host.id),host_name=host.name,entity_id=str(op.id),message=op.message,details={'reason':payload.reason})
    return read_operation(op,await account_language(db,request))
