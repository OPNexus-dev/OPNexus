"""Addresses, ports and certificate mode of the proxy, seen from the backend (1.48).

The backend cannot change anything itself and knows no proxy value of its own: the updater runs `opnexus proxy ...`, which validates, applies,
probes and reverts. What happens without a browser (the deadline ran out, the probe failed, the updater restarted) is written to the audit trail
and announced here, from the updater's "last result"."""
import logging
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditEvent
from app.services import audit_service, updater_client

logger = logging.getLogger(__name__)

ENTITY = "proxy-settings"
# A result older than this is not announced any more (an update after a long downtime must not warn about last month).
ALARM_SECONDS = 24 * 3600
REVERT_ACTIONS = ("proxy_settings_revert", "proxy_settings_revert_failed")


async def last_result() -> dict | None:
    """The updater's last finished change, or None (no updater, nothing ever changed)."""
    try:
        view = await updater_client.proxy_view()
    except (updater_client.UpdaterUnavailable, updater_client.UpdaterRejected):
        return None
    last = view.get("last")
    return last if isinstance(last, dict) and last.get("id") else None


def _details(last: dict) -> dict:
    return {"change_id": last.get("id"), "reason": last.get("reason"), "class": last.get("class"), "source": last.get("source"),
            "changes": last.get("changes") or []}


async def record_outcome(db: AsyncSession) -> str | None:
    """Writes the audit entry of a revert nobody clicked (once per change). Returns the action written."""
    last = await last_result()
    if last is None or last.get("outcome") not in ("reverted", "revert_failed"):
        return None
    action = "proxy_settings_revert" if last["outcome"] == "reverted" else "proxy_settings_revert_failed"
    already = await db.scalar(select(AuditEvent.id).where(AuditEvent.entity_id == f"{ENTITY}:{last['id']}",
                                                          AuditEvent.action.in_(REVERT_ACTIONS)).limit(1))
    if already is not None:
        return None
    message = ("Änderung an Adressen oder Ports zurückgenommen" if action == "proxy_settings_revert"
               else "Zurücknehmen der Änderung an Adressen oder Ports fehlgeschlagen")
    db.add(audit_service.make_event(kind="settings", action=action, status="failed" if last["outcome"] == "revert_failed" else "rolled_back",
                                    entity_id=f"{ENTITY}:{last['id']}", message=message, details=_details(last)))
    await db.commit()
    return action


def _recent(last: dict) -> bool:
    at = last.get("at")
    return isinstance(at, int) and datetime.now(timezone.utc).timestamp() - at < ALARM_SECONDS


async def check_reverted(db: AsyncSession) -> dict[str, dict]:
    """A change of addresses or ports was taken back without anybody pressing a button."""
    last = await last_result()
    if last is None or last.get("outcome") != "reverted" or last.get("reason") == "manual" or not _recent(last):
        return {}
    return {last["id"]: {"grund": {"timeout": "keine Bestätigung von der neuen Adresse", "probe_failed": "Prüfung fehlgeschlagen",
                                   "updater_restart": "Updater neu gestartet"}.get(last.get("reason"), str(last.get("reason"))),
                         "werte": ", ".join(sorted(c["key"] for c in last.get("changes") or []))}}


async def check_failed(db: AsyncSession) -> dict[str, dict]:
    """The revert itself failed: the web interface may be unreachable."""
    last = await last_result()
    if last is None or last.get("outcome") != "revert_failed" or not _recent(last):
        return {}
    return {last["id"]: {"hinweis": "An der Konsole prüfen: docker compose logs proxy, dann 'opnexus proxy status'.",
                         "werte": ", ".join(sorted(c["key"] for c in last.get("changes") or []))}}
