import logging
import uuid
from app.errors import ErrorCode, api_error
from app.services import edit_version
from app.models.port_forward_deployment import PortForwardDeployment
from app.models.npt import NptDeployment
from app.models.ids_profile import IdsProfileDeployment
from app.models.category import CategoryDeployment
from app.models.fw_account import FwAccountDeployment, FwGroupDeployment
from app.models.one_to_one_deployment import OneToOneDeployment
from app.models.outbound_nat_deployment import OutboundNatDeployment

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.user import AdminUser
from app.routers.auth import current_user
from app.services import approval_policy, audit_service, connection_test_service, secret_target_guard
from app.services.policy_service import policy_lock
from app.models.host import OpnsenseHost
from app.models.policy_hierarchy_group import PolicyHierarchyGroup
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.models.rule_deployment import RuleDeployment
from app.models.ipsec_tunnel_deployment import IpsecTunnelDeployment
from app.models.openvpn_instance_deployment import OpenVpnInstanceDeployment
from app.models.wireguard_tunnel_deployment import WireguardTunnelDeployment
from app.models.managed_certificate import ManagedCertificate
from app.models.acme_account import AcmeAccount
from app.models.acme_certificate_request import AcmeCertificateRequest
from app.models.alias_deployment import AliasDeployment
from app.schemas.host import AliasOption, FirmwareInfo, HostBackup, HostCa, HostCertificate, HostConnectionTest, HostConnectionTestResult, HostCreate, HostCredentials, HostRead, HostUpdate, TlsProbeRequest, TlsProbeResult, InterfaceOption, LiveRule
from app.services import backup_store, firewall_url, opnsense_client, opnsense_secret_store, overlay_service, tls_pin_service
from app.services import alias_service
from app.services.alias_service import get_aliases
from app.services.firmware_service import get_firmware_info
from app.services.host_status_service import forget_status, get_statuses, get_statuses_bounded
from app.services.interface_service import get_interfaces, get_protocols
from app.services.live_certificates_service import get_live_cas, get_live_certificates
from app.services.live_rules_service import get_live_rules
from app.services.opnsense_client import OpnsenseAPIError

router = APIRouter(prefix="/hosts", tags=["hosts"])
logger = logging.getLogger(__name__)


def _upstream_error(host: OpnsenseHost, exc: OpnsenseAPIError) -> HTTPException:
    """OpnsenseAPIError's message embeds the raw upstream response body
    (see opnsense_client._do_request) — useful in a log, not something to
    hand an authenticated-but-otherwise-unprivileged (read_only) caller.
    Full detail goes to the backend log (visible via `docker compose logs
    backend` since the logging fix), client gets a generic 502."""
    logger.warning("OPNsense request to host '%s' failed: %s", host.name, exc)
    return api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host.name)


def _version(host: OpnsenseHost) -> str:
    return edit_version.version_of(name=host.name, base_url=host.base_url, verify_tls=host.verify_tls, pin=bool(host.tls_ca_pem),
                                   enabled=host.enabled, cluster=host.cluster_name, group=host.policy_hierarchy_group_id)


def _to_read(host: OpnsenseHost, info: dict) -> HostRead:
    return HostRead(
        version=_version(host),
        id=host.id,
        name=host.name,
        base_url=host.base_url,
        verify_tls=host.verify_tls,
        tls_pinned=bool(host.tls_ca_pem) and host.verify_tls,       # a pin of a connection that is not checked does not protect anything
        tls_fingerprint=tls_pin_service.fingerprint_of(host.tls_ca_pem),
        enabled=host.enabled,
        cluster_name=host.cluster_name,
        policy_hierarchy_group_id=host.policy_hierarchy_group_id,
        created_at=host.created_at,
        status=info.get("status", "offline"),
        carp_status=info.get("carp_status"),
        status_detail=info.get("status_detail"),
        carp_maintenance_mode=bool(info.get("carp_maintenance_mode")),
    )


async def _get_host_or_404(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    host = await db.get(OpnsenseHost, host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return host


@router.get("", response_model=list[HostRead])
async def list_hosts(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(OpnsenseHost).order_by(OpnsenseHost.name))
    hosts = result.scalars().all()
    # Never waits long for one dead firewall (RV19 F-A3): a firewall that has not answered after about a second keeps its last known state, or reads "unknown".
    statuses = await get_statuses_bounded(hosts)
    return [_to_read(host, statuses.get(host.id, {})) for host in hosts]


async def _checked_pin(base_url: str, pem: str) -> str:
    """Validate the PEM and prove the firewall really presents it."""
    try:
        tls_pin_service.parse_pem(pem)
    except tls_pin_service.TlsPinError:
        raise api_error(422, ErrorCode.TLS_PEM_INVALID)
    try:
        await tls_pin_service.verify_matches(base_url, pem)
    except tls_pin_service.TlsPinError as exc:
        logger.warning("TLS pin for %s rejected: %s", base_url, exc)
        raise api_error(422, ErrorCode.TLS_PIN_MISMATCH)
    return pem.strip() + "\n"


@router.post("/tls-probe", response_model=TlsProbeResult)
async def tls_probe(payload: TlsProbeRequest):
    """Read (not trust) the certificate a firewall presents, so a human can compare
    its fingerprint with the one shown on the firewall before pinning it."""
    try:
        return await tls_pin_service.probe(payload.base_url.rstrip("/"))
    except tls_pin_service.TlsPinError as exc:
        logger.warning("TLS probe %s failed: %s", payload.base_url, exc)
        raise api_error(502, ErrorCode.TLS_PROBE_FAILED)


@router.post("/connection-test", response_model=HostConnectionTestResult)
async def connection_test(payload: HostConnectionTest, db: AsyncSession = Depends(get_db)):
    """Try a firewall before adding it: reachable, certificate, key and rights. Reads only, stores nothing."""
    await _ensure_url_free(db, payload.base_url)
    base_url = payload.base_url.rstrip("/")
    pinned_pem = await _checked_pin(base_url, payload.tls_ca_pem) if payload.tls_ca_pem else None
    # The same settings create_host would store, so that what was tried is what gets saved.
    return await connection_test_service.run(base_url=base_url, api_key=payload.api_key, api_secret=payload.api_secret,
                                             verify_tls=payload.verify_tls or bool(pinned_pem), tls_ca_pem=pinned_pem)


def _same_url(a: str, b: str) -> bool:
    def spelled(url: str) -> str:
        try:
            return firewall_url.canonical_base_url(url).lower()      # rows saved before may be spelled differently
        except ValueError:
            return url.strip().rstrip("/").lower()
    return spelled(a) == spelled(b)


async def _ensure_url_free(db: AsyncSession, base_url: str, exclude_id: uuid.UUID | None = None) -> None:
    """One firewall, one entry: the same address twice would double every rollout, alert and backup (T4)."""
    for other in (await db.scalars(select(OpnsenseHost))).all():
        if other.id != exclude_id and _same_url(other.base_url, base_url):
            raise api_error(409, ErrorCode.HOST_URL_EXISTS, host=other.name)


def _same_target(a: str, b: str) -> bool:
    """Do requests to both addresses go to the same place the same way? Compared in the canonical spelling (firewall_url):
    another scheme, host, port or path is another target, and so is an address that goes directly instead of through the
    management tunnel or the other way round."""
    try:
        x, y = firewall_url.canonical_base_url(a), firewall_url.canonical_base_url(b)
    except ValueError:
        return False
    return x == y and overlay_service.proxy_for(a) == overlay_service.proxy_for(b)


def _connection_settings(host: OpnsenseHost) -> dict:
    """Where and how OPNexus reaches a firewall, for the audit trail: no key, no secret; a pin as its fingerprints."""
    try:
        pin = ", ".join(c["sha256"] for c in tls_pin_service.parse_pem(host.tls_ca_pem)) if host.tls_ca_pem else None
    except tls_pin_service.TlsPinError:
        pin = "?"
    return {"base_url": host.base_url, "verify_tls": host.verify_tls, "tls_pin": pin}


def _connection_failure_reason(exc: Exception) -> str:
    """A short machine code for the UI (hosts.connection.<code>): why the first call to the firewall failed."""
    text = str(exc)
    if isinstance(exc, opnsense_client.OpnsenseForbiddenError):
        return "forbidden"
    if text.startswith("401 ") or text.startswith("403 "):
        return "credentials" if text.startswith("401 ") else "forbidden"
    if "TLS-Zertifikat" in text or "CERTIFICATE_VERIFY_FAILED" in text:
        return "tls"
    if "Verbindung zu" in text:
        return "unreachable"
    return "other"


@router.post("", response_model=HostRead, status_code=201)
async def create_host(payload: HostCreate, db: AsyncSession = Depends(get_db)):
    existing = await db.scalar(select(OpnsenseHost).where(OpnsenseHost.name == payload.name))
    if existing:
        raise api_error(409, ErrorCode.HOST_MIT_DIESEM_NAMEN_EXISTIERT_BEREITS)
    await _ensure_url_free(db, payload.base_url)
    if payload.policy_hierarchy_group_id and not await db.get(PolicyHierarchyGroup, payload.policy_hierarchy_group_id):
        raise api_error(400, ErrorCode.POLICY_HIERARCHIE_GRUPPE_NICHT_GEFUNDEN)

    base_url = payload.base_url.rstrip("/")
    pinned_pem = await _checked_pin(base_url, payload.tls_ca_pem) if payload.tls_ca_pem else None
    host = OpnsenseHost(
        name=payload.name,
        base_url=base_url,
        api_key=payload.api_key,
        verify_tls=payload.verify_tls or bool(pinned_pem),
        tls_ca_pem=pinned_pem,
        enabled=payload.enabled,
        cluster_name=(payload.cluster_name or "").strip() or None,
        policy_hierarchy_group_id=payload.policy_hierarchy_group_id,
    )
    db.add(host)
    await db.flush()
    opnsense_secret_store.save_secret(host.id, payload.api_secret)
    if payload.verify_connection:
        # The call that decides "online" in the host list: if it works here, the host shows up online right away.
        try:
            await opnsense_client.get_vip_status(host)
        except opnsense_client.OpnsenseAPIError as exc:
            await db.rollback()
            opnsense_secret_store.delete_secret(host.id)
            raise api_error(422, ErrorCode.HOST_CONNECTION_FAILED, reason=_connection_failure_reason(exc)) from exc
    await db.commit()

    statuses = await get_statuses([host])
    return _to_read(host, statuses.get(host.id, {}))


@router.get("/{host_id}", response_model=HostRead)
async def get_host(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await _get_host_or_404(db, host_id)
    statuses = await get_statuses([host])
    return _to_read(host, statuses.get(host.id, {}))


@router.patch("/{host_id}", response_model=HostRead)
async def update_host(host_id: uuid.UUID, payload: HostUpdate, request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    await policy_lock(db)
    host = await _get_host_or_404(db, host_id)
    await edit_version.check(db, payload.expected_version, _version(host), "host", str(host.id), named=False)
    if (payload.base_url is not None or payload.enabled is not None or payload.clear_cluster_name
            or payload.cluster_name is not None):
        # An open rule cleanup (1.31) reverts through this address and this cluster pairing: not while it is open.
        from app.services.host_maintenance_service import ensure_no_open_cleanup
        await ensure_no_open_cleanup(db, [host])

    if payload.name is not None:
        existing = await db.scalar(
            select(OpnsenseHost).where(OpnsenseHost.name == payload.name, OpnsenseHost.id != host_id)
        )
        if existing:
            raise api_error(409, ErrorCode.HOST_MIT_DIESEM_NAMEN_EXISTIERT_BEREITS)
        host.name = payload.name
    connection_before = _connection_settings(host)
    new_credentials = payload.api_key is not None      # both or neither (HostUpdate)
    new_target = False
    if payload.base_url is not None:
        await _ensure_url_free(db, payload.base_url, exclude_id=host_id)
        new_target = not _same_target(host.base_url, payload.base_url)
        # The saved key and secret stay with the address they were saved for: no certificate stands in for typing them again.
        secret_target_guard.refuse_kept_secret("host", target_changed=new_target, secret_stored=opnsense_secret_store.read_secret(host.id) is not None,
                                               typed=new_credentials, cleared=False)
        host.base_url = payload.base_url
    if payload.verify_tls is not None:
        host.verify_tls = payload.verify_tls
        if not payload.verify_tls and not payload.tls_ca_pem:
            host.tls_ca_pem = None       # a pin of a connection that is not checked is a pin that does nothing (the client ignores it): it must not look like one, nor count as one
    if payload.clear_tls_pin:
        host.tls_ca_pem = None
    elif payload.tls_ca_pem:
        host.tls_ca_pem = await _checked_pin(host.base_url, payload.tls_ca_pem)
        host.verify_tls = True
    if payload.enabled is not None:
        host.enabled = payload.enabled
    scope_before = await approval_policy.required_scope(db) if (payload.clear_cluster_name or payload.cluster_name is not None) else None
    if payload.clear_cluster_name:
        host.cluster_name = None
    elif payload.cluster_name is not None:
        host.cluster_name = payload.cluster_name.strip() or None   # "" means "no cluster", never a cluster of its own (the duty counts partners by name)
    if scope_before is not None:
        # Leaving a cluster takes the partner's duty with it when only the other node was picked (R18): said out loud, never for a token.
        await db.flush()
        await approval_policy.settle_host_change(db, request, scope_before, actor=user.username, host=host)
    if payload.clear_policy_hierarchy_group_id:
        host.policy_hierarchy_group_id = None
    elif payload.policy_hierarchy_group_id is not None:
        if not await db.get(PolicyHierarchyGroup, payload.policy_hierarchy_group_id):
            raise api_error(400, ErrorCode.POLICY_HIERARCHIE_GRUPPE_NICHT_GEFUNDEN)
        host.policy_hierarchy_group_id = payload.policy_hierarchy_group_id

    connection_after = _connection_settings(host)
    if connection_after != connection_before or new_credentials:
        moved = connection_after["base_url"] != connection_before["base_url"]
        db.add(audit_service.make_event(
            kind="host", action="connection_changed", status="success", entity_id=str(host.id), entity_name=host.name,
            host_id=str(host.id), host_name=host.name,
            message=f"{connection_before['base_url']} → {connection_after['base_url']}" if moved else None,
            details={"before_payload": connection_before, "after_payload": connection_after, "api_credentials_replaced": new_credentials}))
    previous_secret = None
    if new_credentials:
        # The new secret is in place before the new address is: the saved one is never readable next to another address.
        previous_secret = opnsense_secret_store.read_secret(host.id)
        host.api_key = payload.api_key
        opnsense_secret_store.save_secret(host.id, payload.api_secret)
    try:
        await db.commit()
    except Exception:
        if new_credentials:      # key (database) and secret (file) belong together: put the old secret back
            if previous_secret is None:
                opnsense_secret_store.delete_secret(host.id)
            else:
                opnsense_secret_store.save_secret(host.id, previous_secret)
        raise
    if new_target or new_credentials:
        forget_status(host.id)
    statuses = await get_statuses([host])
    return _to_read(host, statuses.get(host.id, {}))


@router.put("/{host_id}/api-credentials", response_model=HostRead)
async def replace_api_credentials(host_id: uuid.UUID, payload: HostCredentials, db: AsyncSession = Depends(get_db)):
    """Replace API key and secret (a firewall that was reset, a rotated key). Tried on the firewall first, stored only when that works."""
    await policy_lock(db)
    host = await _get_host_or_404(db, host_id)
    # A separate object, never added to the session: nothing of the new values can reach the database before the firewall accepted them.
    trial = OpnsenseHost(id=host.id, name=host.name, base_url=host.base_url, api_key=payload.api_key, verify_tls=host.verify_tls, tls_ca_pem=host.tls_ca_pem)
    try:
        with opnsense_client.trying_secret(trial, payload.api_secret):
            await opnsense_client.get_vip_status(trial)
    except OpnsenseAPIError as exc:
        raise api_error(422, ErrorCode.HOST_CONNECTION_FAILED, reason=_connection_failure_reason(exc)) from exc
    previous = opnsense_secret_store.read_secret(host.id)
    host.api_key = payload.api_key
    opnsense_secret_store.save_secret(host.id, payload.api_secret)
    try:
        await db.commit()
    except Exception:
        # Key (database) and secret (file) belong together: put the old secret back.
        if previous is None:
            opnsense_secret_store.delete_secret(host.id)
        else:
            opnsense_secret_store.save_secret(host.id, previous)
        raise
    forget_status(host.id)
    statuses = await get_statuses([host])
    return _to_read(host, statuses.get(host.id, {}))


@router.delete("/{host_id}", status_code=204)
async def delete_host(host_id: uuid.UUID, request: Request, confirm_name: str = Query(default="", max_length=120), db: AsyncSession = Depends(get_db),
                      user: AdminUser = Depends(current_user)):
    """Deleting a host drops its stored credentials at once, so the caller must name it (like every other destructive
    action in OPNexus), not only a click in the UI: `DELETE /api/hosts/{id}?confirm_name=<name>` (T4)."""
    await policy_lock(db)
    host = await db.get(OpnsenseHost, host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    if confirm_name != host.name:
        raise api_error(409, ErrorCode.HOSTNAMEN_EXAKT_EINGEBEN)
    # An open rule cleanup (1.31) holds a revert deadline and snapshots for this host (and its cluster peers).
    from app.services.host_maintenance_service import ensure_no_open_cleanup
    await ensure_no_open_cleanup(db, [host])
    from app.services.blueprint_service import ensure_host_free   # an open set-up run from a blueprint holds the host (R20)
    await ensure_host_free(db, host_id)
    from app.services import fleet_job_runner   # a plugin job step that is under way (or unresolved) holds the host (1.47, B-4)
    if await fleet_job_runner.host_in_any_job(db, host_id):
        raise api_error(409, ErrorCode.PLUGIN_JOB_HOST_BUSY, hosts=host.name)
    # Both deployment tables FK to opnsense_hosts with ondelete=CASCADE, so
    # deleting the host would silently drop OPNexus's only record of what
    # it pushed there — the rule/alias itself stays live on the actual
    # firewall, now completely untracked. Block until those are cleared
    # (delete the rule/alias, or remove it as a target and clean up the
    # deployment under "Prüfen & Push").
    if await db.scalar(select(RuleDeployment.id).where(RuleDeployment.host_id == host_id).limit(1)):
        raise api_error(409, ErrorCode.HOST_HAT_NOCH_AKTIVE_REGEL_DEPLOYMENTS_DIESE_ZUERST_0BF41721)
    if await db.scalar(select(AliasDeployment.id).where(AliasDeployment.host_id == host_id).limit(1)):
        raise api_error(409, ErrorCode.HOST_HAT_NOCH_AKTIVE_ALIAS_DEPLOYMENTS_DIESE_ZUERST_F4A3ED46)
    if await db.scalar(select(IdsProfileDeployment.id).where(IdsProfileDeployment.host_id == host_id).limit(1)):
        raise api_error(409, ErrorCode.HOST_HAT_NOCH_IDS_PROFIL)
    for deployment_model in (PortForwardDeployment, OneToOneDeployment, OutboundNatDeployment, NptDeployment):
        if await db.scalar(select(deployment_model.id).where(deployment_model.host_id == host_id).limit(1)):
            raise api_error(409, ErrorCode.HOST_HAT_NOCH_NAT_DEPLOYMENTS_DIESE_ZUERST_GEZIELT_0C2A9E85)
    if await db.scalar(select(CategoryDeployment.id).where(CategoryDeployment.host_id == host_id).limit(1)):
        raise api_error(409, ErrorCode.HOST_HAT_NOCH_KATEGORIE_DEPLOYMENTS)
    for deployment_model in (FwAccountDeployment, FwGroupDeployment):          # 1.47 B-2a: the accounts would stay on the firewall, untracked (and the way back lost)
        if await db.scalar(select(deployment_model.id).where(deployment_model.host_id == host_id).limit(1)):
            raise api_error(409, ErrorCode.HOST_HAT_NOCH_FIREWALL_KONTEN)
    if await db.scalar(select(PolicyHierarchyRuleDeployment.id).where(PolicyHierarchyRuleDeployment.host_id == host_id).limit(1)):
        raise api_error(409, ErrorCode.HOST_HAT_NOCH_AKTIVE_POLICY_HIERARCHIE_DEPLOYMENTS_DIESE_ADD78845)
    # VPN tunnels, certificates and ACME objects likewise cascade away with the host
    # while staying live on the firewall: block until they are removed there.
    for deployment_model in (IpsecTunnelDeployment, OpenVpnInstanceDeployment, WireguardTunnelDeployment):
        if await db.scalar(select(deployment_model.id).where(deployment_model.host_id == host_id).limit(1)):
            raise api_error(409, ErrorCode.HOST_HAT_NOCH_VPN_ODER_ZERTIFIKATS_OBJEKTE_DIESE_ZUERST_ENTFERNEN)
    for cert_model in (ManagedCertificate, AcmeAccount, AcmeCertificateRequest):
        # A never-deployed draft only exists locally and may go with the host.
        if await db.scalar(
            select(cert_model.id).where(
                cert_model.host_id == host_id,
                (cert_model.opnsense_uuid.is_not(None)) | (cert_model.status == "success"),
            ).limit(1)
        ):
            raise api_error(409, ErrorCode.HOST_HAT_NOCH_VPN_ODER_ZERTIFIKATS_OBJEKTE_DIESE_ZUERST_ENTFERNEN)
    from app.models.host_operation import HostOperation
    from app.services.host_maintenance_service import ACTIVE
    if await db.scalar(select(HostOperation.id).where(HostOperation.host_id == host_id, HostOperation.status.in_(ACTIVE)).limit(1)):
        raise api_error(409, ErrorCode.HOST_HAT_EINE_OFFENE_WARTUNGSAKTION_ZUERST_PRUEFEN_UND_8CC5FBE0)
    # Guarded Change (alpha, r5 review F3): an open operation or one that holds the write lock blocks the deletion - the
    # firewall may still hold an unconfirmed change. Exception: an operation an admin already released without proof
    # (firewall gone for good) ends here, recorded; its rows stay (host_id ON DELETE SET NULL keeps the audit trail).
    from app.models.guarded_change import GuardedChangeOperation
    from app.services.guarded_change.service import event as gc_event, now as gc_now
    gc_ops = (await db.scalars(select(GuardedChangeOperation).where(
        GuardedChangeOperation.host_id == host_id,
        (GuardedChangeOperation.holds_lock.is_(True)) | (GuardedChangeOperation.state != "done")))).all()
    blocking = [o for o in gc_ops if o.state != "released"]
    if blocking:
        raise api_error(409, ErrorCode.GUARDED_CHANGE_LOCKED, op_id=str(blocking[0].id), state=blocking[0].state)
    # r7 (review R6R-01): an uncleared BLOCKING alarm blocks the deletion as well - deleting and re-adding the
    # firewall must not be a way around "the protection state is not proven" (only a firewall verification clears it)
    from app.models.guarded_change import GuardedChangeAlert
    open_alarm = await db.scalar(select(GuardedChangeAlert).where(
        GuardedChangeAlert.host_id == host_id, GuardedChangeAlert.blocks.is_(True), GuardedChangeAlert.cleared_at.is_(None)).limit(1))
    if open_alarm is not None:
        raise api_error(409, ErrorCode.GUARDED_CHANGE_LOCKED, kind="alarm", alert_id=str(open_alarm.id), state="late_alarm")
    for o in gc_ops:
        o.state, o.holds_lock, o.change_state, o.finished_at = "done", False, "unknown", gc_now()
        o.outcome = o.outcome or "failed"
        o.message = "Firewall aus OPNexus entfernt, nachdem der Vorgang ohne Nachweis freigegeben war. Zustand unbekannt."
        gc_event(o, "host_removed_after_release_without_proof", lock_released=True)
    # Local drafts cascade away with the host; their file-backed secrets must not outlive them.
    from app.services import acme_secret_store, cert_key_store
    draft_certs = (await db.scalars(select(ManagedCertificate.id).where(ManagedCertificate.host_id == host_id))).all()
    draft_accounts = (await db.scalars(select(AcmeAccount.id).where(AcmeAccount.host_id == host_id))).all()
    scope_before = await approval_policy.required_scope(db)
    await db.delete(host)
    if scope_before is not None:
        # The picked firewall (or the one that held its partner under the duty) is gone: a smaller or empty duty is said out loud (R18).
        await db.flush()
        await approval_policy.settle_host_change(db, request, scope_before, actor=user.username, host=host, gone=host_id)
    # Gateway alert switches of this host would otherwise stay in the settings forever (and count against the limit).
    from app.services import notification_settings_service
    settings_row = await notification_settings_service.get_settings(db)
    prefix = f"{host_id}:"
    if any(str(m).startswith(prefix) for m in settings_row.gateway_alert_muted or []):
        settings_row.gateway_alert_muted = [m for m in settings_row.gateway_alert_muted if not str(m).startswith(prefix)]
    await db.commit()
    opnsense_secret_store.delete_secret(host_id)
    for cert_id in draft_certs:
        cert_key_store.delete_secret(cert_id)
    for account_id in draft_accounts:
        acme_secret_store.delete_secret(account_id)


@router.get("/{host_id}/live-rules", response_model=list[LiveRule])
async def live_rules(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await _get_host_or_404(db, host_id)
    try:
        return await get_live_rules(host)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


@router.get("/{host_id}/certificates", response_model=list[HostCertificate])
async def certificates(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await _get_host_or_404(db, host_id)
    try:
        return await get_live_certificates(host)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


@router.get("/{host_id}/cas", response_model=list[HostCa])
async def cas(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await _get_host_or_404(db, host_id)
    try:
        return await get_live_cas(host)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


@router.post("/{host_id}/backups", response_model=HostBackup, status_code=201)
async def trigger_backup(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await _get_host_or_404(db, host_id)
    try:
        content = await opnsense_client.download_backup(host)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc
    backup_id = backup_store.save_snapshot(host_id, content)
    return next(s for s in backup_store.list_snapshots(host_id) if s["id"] == backup_id)


@router.get("/{host_id}/backups", response_model=list[HostBackup])
async def list_host_backups(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await _get_host_or_404(db, host_id)
    return backup_store.list_snapshots(host_id)


@router.get("/{host_id}/backups/{backup_id}")
async def download_host_backup(
    host_id: uuid.UUID, backup_id: str,
    db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user),
):
    """Raw config.xml snapshot — contains password hashes, VPN keys and other
    firewall secrets, so unlike the (metadata-only) listing it is not part of
    the "read_only may GET everything" allowance. Every attempt is audited
    (who/which snapshot, never the content)."""
    host = await _get_host_or_404(db, host_id)
    event = {"kind": "backup", "action": "download", "entity_id": backup_id[:36], "host_id": str(host_id), "host_name": host.name}
    # Who may download is decided before this runs (permission backups.download; a refusal is audited by the middleware).
    content = backup_store.read_snapshot(host_id, backup_id)
    if content is None:
        raise api_error(404, ErrorCode.BACKUP_NICHT_GEFUNDEN)
    await audit_service.persist(**event, status="accepted")
    return Response(
        content=content,
        media_type="application/xml",
        headers={"Content-Disposition": f'attachment; filename="{backup_id}"'},
    )


@router.get("/{host_id}/firmware-info", response_model=FirmwareInfo)
async def firmware_info(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await _get_host_or_404(db, host_id)
    try:
        return await get_firmware_info(host)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


@router.get("/{host_id}/interfaces", response_model=list[InterfaceOption])
async def interfaces(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await _get_host_or_404(db, host_id)
    try:
        return await get_interfaces(host)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


@router.get("/{host_id}/protocols", response_model=list[InterfaceOption])
async def protocols(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await _get_host_or_404(db, host_id)
    try:
        return await get_protocols(host)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


@router.get("/{host_id}/aliases", response_model=list[AliasOption], response_model_exclude_defaults=True)    # "managed" only where it is true
async def aliases(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await _get_host_or_404(db, host_id)
    managed = await alias_service.managed_names(db, host.id)
    try:
        return [a.model_copy(update={"managed": a.name in managed}) for a in await get_aliases(host)]
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc
