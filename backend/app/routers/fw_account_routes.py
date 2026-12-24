"""The steps the routers of the firewall accounts and groups share (1.47, B-2a): the target check, a rollout, taking an account off a firewall, a retried rollback."""
from __future__ import annotations

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.schemas.fw_account import FwDeploy, FwRemove
from app.services import fw_account_deploy_service as engine, fw_account_service as svc
from app.services.opnsense_client import OpnsenseAPIError
from app.services.policy_service import effective_hosts


def wave_hosts(obj, host_ids: list[uuid.UUID] | None) -> list:
    """The enabled targets, or the chosen subset of them (a wave); a firewall that is no target of the object is refused (ACCOUNTS_WAVE_HOSTS_INVALID)."""
    targets = [h for h in effective_hosts(obj) if h.enabled]
    if host_ids is None:
        return targets
    by_id = {h.id: h for h in targets}
    if not host_ids or any(h not in by_id for h in host_ids) or len(set(host_ids)) != len(host_ids):
        raise api_error(422, ErrorCode.ACCOUNTS_WAVE_HOSTS_INVALID)
    return [by_id[h] for h in host_ids]


async def target_check(db: AsyncSession, obj, host_ids: list[uuid.UUID] | None) -> dict:
    hosts = wave_hosts(obj, host_ids)
    checks = await engine.check_all(db, obj, hosts)
    await db.commit()                                  # what the reading found of a hand-made change is kept (``record_drift``): list and tab show it
    return {"hosts": [engine.check_dict(c) for c in checks]}


async def deploy_accounts(db: AsyncSession, obj, body: FwDeploy) -> list:
    if body.preview_token is None:
        raise api_error(422, ErrorCode.ACCOUNTS_INPUT_INVALID, field="preview_token")
    wave = wave_hosts(obj, body.host_ids)                                # validated before the token is compared: a wrong host is a wrong request
    plan = svc.preview(obj, body.host_ids)
    if body.preview_token != plan["token"]:
        raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    if any(d.status in svc.OPEN for d in obj.deployments):
        raise api_error(409, ErrorCode.OFFENES_DEPLOYMENT_ZUERST_BESTAETIGEN_ODER_ROLLBACK_KLAEREN)
    actionable = {r["host_id"] for r in plan["hosts"] if r["action"] in ("create", "update", "remove")}
    hosts = [h for h in wave if str(h.id) in actionable]
    if not hosts:
        # Nothing to write here, but the target check may still say "blocked" (a delete of the account OPNexus works with is the case: it is not deployed, so
        # there is no action, and the check says accounts_mgmt_delete). The answer must be the one the check gave (live test C, finding 8).
        try:
            engine.refuse_blocks(await engine.check_all(db, obj, wave))
        except OpnsenseAPIError as exc:
            raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=wave[0].name) from exc
        raise api_error(409, ErrorCode.ACCOUNTS_NOTHING_TO_DEPLOY)
    try:
        return await engine.deploy(db, obj, hosts, acknowledged_risks=body.acknowledged_risks, comment=body.comment)
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=hosts[0].name) from exc


async def undeploy_from_host(db: AsyncSession, obj, host, body: FwRemove) -> None:
    plan = svc.preview(obj)
    if body.preview_token != plan["token"]:
        raise api_error(409, ErrorCode.ZIELE_ODER_DEPLOYMENT_WURDEN_GEAENDERT_VORSCHAU_AKTUALISIEREN)
    entry = next((h for h in plan["hosts"] if h["host_id"] == str(host.id)), None)
    if entry is None:
        raise api_error(404, ErrorCode.DEPLOYMENT_NICHT_GEFUNDEN)
    if not entry["can_remove"]:
        raise api_error(409, ErrorCode.NUR_FRUEHERE_AKTIVE_ZIELE_OHNE_OFFENEN_ROLLBACK_KOENNEN_06DE0ADB)
    try:
        await engine.remove_from_host(db, obj, host, acknowledged_risks=body.acknowledged_risks)
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host.name) from exc


async def retry_rollback(db: AsyncSession, obj, host_id: uuid.UUID) -> None:
    plan = svc.preview(obj)
    entry = next((h for h in plan["hosts"] if h["host_id"] == str(host_id)), None)
    if entry is None:
        raise api_error(404, ErrorCode.DEPLOYMENT_NICHT_GEFUNDEN)
    if not entry["can_retry_rollback"]:
        raise api_error(409, ErrorCode.FUER_DIESES_ZIEL_LIEGT_KEIN_WIEDERHOLBARER_ROLLBACK_VOR)
    deployment = next(d for d in obj.deployments if d.host_id == host_id)
    reverted = await engine.revert_deployment(db, deployment)
    await db.commit()
    if not reverted:
        raise api_error(502, ErrorCode.ROLLBACK_ERNEUT_FEHLGESCHLAGEN_PRUEFE_DIE_ERREICHBARKEIT_DER_FIREWALL)
