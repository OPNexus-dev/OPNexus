"""The audit trail builds ``requested_payload`` of a group deployment through ``<kind>_deploy_service._build_payload`` (audit_service.deployment_history); the
engine for both kinds is ``fw_account_deploy_service``."""
from app.models.fw_account import FwGroup
from app.models.host import OpnsenseHost
from app.services.fw_account_service import group_payload


def _build_payload(group: FwGroup, host: OpnsenseHost | None = None) -> dict:
    return group_payload(group)
