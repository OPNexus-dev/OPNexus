"""Webhook + email delivery for notification_service.py. Webhook uses httpx
(already the project's only HTTP client); email uses stdlib smtplib/email,
run via asyncio.to_thread since smtplib is blocking — no new dependency
needed (requirements.txt has no SMTP library, and this project deliberately
avoids adding dependencies where the standard library already covers it).
"""
import asyncio
import hashlib
import hmac
import json
import smtplib
import ssl
from email.message import EmailMessage

import httpx

from app import runtime_settings
from app.config import settings
from app.models.notification import NotificationProblem, NotificationSettings
from app.services import notification_i18n, notification_secret_store, url_guard


class NotificationDeliveryError(Exception):
    pass


_LABELS = {
    "host_offline": "Host nicht erreichbar",
    "cert_expiry": "Zertifikat läuft ab",
    "rule_drift": "Regel-Drift im Cluster",
    "revert_failed": "Rollback fehlgeschlagen",
    "maintenance_unknown": "Wartungsergebnis unklar",
    "carp_split_brain": "CARP-Zustand kritisch",
    "nat_drift": "NAT-Drift im Cluster",
    "network_drift": "Netzwerk-Abweichung im Cluster",
    "carp_auto_revert_failed": "CARP-Auto-Revert fehlgeschlagen",
    "scheduled_maintenance_failed": "Geplante Wartung nicht ausgeführt",
    "backup_stale": "Kein aktuelles Backup",
    "backup_offsite_failed": "Offsite-Backup fehlgeschlagen",
    "compliance_finding": "Sicherheitsbefund",
    "gateway_down": "Gateway gestört",
    "resource_threshold": "Ressourcen-Schwelle überschritten",
    "service_down": "Dienst ausgefallen",
    "api_rights_missing": "API-Rechte fehlen",
    "server_disk": "Platte des OPNexus-Servers fast voll",
    "rollout_paused": "Rollout angehalten",
    "rollout_start_failed": "Rollout nicht automatisch gestartet",
    "ha_standby_down": "Hochverfügbarkeit: Standby repliziert nicht",
    "ha_replication_lag": "Hochverfügbarkeit: Replikationsverzug",
    "ha_slot_retention": "Hochverfügbarkeit: Replikationsslot",
    "ha_sync_stale": "Hochverfügbarkeit: Geheimnis-Abgleich veraltet",
    "ha_split_brain": "Hochverfügbarkeit: zwei Primäre (Split-Brain)",
    "ha_agent_down": "Hochverfügbarkeit: Agent antwortet nicht",
    "approval_pending": "Freigabe-Antrag",
    "approvals_disabled": "Freigabepflicht ausgeschaltet",
    "alarm_muted": "Stummschaltung geändert",
    "rule_review_due": "Regel-Prüfung fällig",
    "rule_expiring": "Regel läuft ab",
    "rule_expiry_problem": "Regel-Ablauf nicht ausgeführt",
    "network_batch_partial": "Sammeländerung nicht sauber beendet",
    "dhcp_pool_exhausted": "DHCP-Bereich fast voll",
    "kea_ha_partner": "Kea-HA: Partner nicht erreichbar",
    "test": "Testbenachrichtigung",
}


def render_message(problem: NotificationProblem, transition: str, language: str | None = None) -> tuple[str, str]:
    """transition: "opened" | "resolved". Single source of copy for both
    delivery channels, so webhook and email never drift in wording.
    ``language``: "de" (the source texts) or "en"; None = the language of the running delivery
    (notification_i18n.current(), set once per check cycle from the notification settings)."""
    language = language or notification_i18n.current()
    if problem.problem_type in notification_i18n.APPROVAL_TYPES:
        return notification_i18n.render_approval(problem, transition, language)
    if problem.problem_type == "alarm_muted":
        return notification_i18n.render_mute(problem, language)
    if problem.problem_type in notification_i18n.LIFECYCLE_TYPES:
        return notification_i18n.render_lifecycle(problem, transition, language)
    label = notification_i18n.label(problem.problem_type, language, _LABELS)
    if transition == "resolved":
        suffix = notification_i18n.RESOLVED_EN if language == "en" else "behoben"
        subject = f"OPNexus: {label} {suffix}"
    else:
        subject = f"OPNexus: {label}"

    lines = [subject, ""]
    for key, value in problem.context.items():
        line = notification_i18n.body_line(key, value, language)
        if line is not None:
            lines.append(line)
    body = "\n".join(lines)
    return subject, body


async def send_webhook(settings_row: NotificationSettings, problem: NotificationProblem, transition: str) -> None:
    if not settings_row.webhook_url:
        raise NotificationDeliveryError("Keine Webhook-URL konfiguriert")
    subject, body = render_message(problem, transition)
    payload = {
        "problem_type": problem.problem_type,
        "transition": transition,
        "subject": subject,
        "message": body,
        "context": problem.context,
    }
    raw = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if settings_row.webhook_signing_secret_set:
        secret = notification_secret_store.read_secret("webhook_signing_secret")
        if not secret:
            # Fail closed: silently sending an UNSIGNED message to a receiver that
            # was told to expect signatures would change the authentication
            # behaviour without anyone noticing.
            raise NotificationDeliveryError(
                "Signaturschlüssel für den Webhook ist konfiguriert, aber nicht lesbar – bitte neu setzen"
            )
        signature = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        headers["X-OPNexus-Signature"] = f"sha256={signature}"

    try:
        url_guard.validate_url(settings_row.webhook_url)
        await url_guard.ensure_resolved_safe(settings_row.webhook_url)
    except ValueError as exc:
        raise NotificationDeliveryError(f"Webhook-Adresse nicht erlaubt: {exc}") from None
    try:
        # follow_redirects stays off: a redirect must not move the request to an address the check above never saw.
        async with url_guard.guarded_client(timeout=runtime_settings.value("opnsense_timeout"), follow_redirects=False) as client:
            with url_guard.muted():
                resp = await client.post(settings_row.webhook_url, content=raw, headers=headers)
                resp.raise_for_status()
    except httpx.HTTPError as exc:
        # str(exc) names the full URL, which often is the credential itself
        # (token in path/query) — keep it out of messages and logs.
        reason = url_guard.failure_reason(exc)
        raise NotificationDeliveryError(f"Webhook-Zustellung fehlgeschlagen ({reason})") from None


def _tls_context() -> ssl.SSLContext:
    """Verifying context (certificate chain AND hostname). smtplib's own default
    when no context is passed is an *unverifying* one — the connection would be
    encrypted but could be impersonated."""
    return runtime_settings.smtp_ssl_context()


def _send_email_sync(settings_row: NotificationSettings, subject: str, body: str) -> None:
    password = notification_secret_store.read_secret("smtp_password")
    authenticated = bool(settings_row.smtp_username and settings_row.smtp_password_set)
    if authenticated and not password:
        raise NotificationDeliveryError("SMTP-Passwort ist konfiguriert, aber nicht lesbar – bitte neu setzen")
    if authenticated and settings_row.smtp_security == "none" and not settings.allow_insecure_smtp_auth:
        raise NotificationDeliveryError(
            "SMTP-Anmeldung ohne Verschlüsselung ist deaktiviert – STARTTLS oder SSL/TLS wählen"
        )
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = settings_row.smtp_from_address
    message["To"] = ", ".join(settings_row.smtp_to_addresses)
    message.set_content(body)

    timeout = runtime_settings.value("notification_smtp_timeout_seconds")
    if settings_row.smtp_security == "ssl":
        client = smtplib.SMTP_SSL(
            settings_row.smtp_host, settings_row.smtp_port, timeout=timeout, context=_tls_context()
        )
    else:
        client = smtplib.SMTP(settings_row.smtp_host, settings_row.smtp_port, timeout=timeout)
    try:
        if settings_row.smtp_security == "starttls":
            client.starttls(context=_tls_context())
        if authenticated:
            client.login(settings_row.smtp_username, password)
        client.send_message(message)
    finally:
        try:
            client.quit()
        except (smtplib.SMTPException, OSError):
            client.close()


async def send_email(settings_row: NotificationSettings, subject: str, body: str) -> None:
    if not settings_row.smtp_host or not settings_row.smtp_from_address or not settings_row.smtp_to_addresses:
        raise NotificationDeliveryError("SMTP-Konfiguration unvollständig")
    try:
        await asyncio.to_thread(_send_email_sync, settings_row, subject, body)
    except NotificationDeliveryError:
        raise
    except (OSError, smtplib.SMTPException) as exc:
        raise NotificationDeliveryError(f"E-Mail-Zustellung fehlgeschlagen: {exc}") from exc
