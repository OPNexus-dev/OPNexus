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
import socket
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

import httpx

from app import runtime_settings
from app.config import settings
from app.models.notification import NotificationProblem, NotificationSettings
from app.services import notification_i18n, notification_secret_store, url_guard


class NotificationDeliveryError(Exception):
    """A delivery that did not work. The message is German source prose for the log/list; ``kind`` is the cause CLASS as a machine code the
    interface turns into words (U3b B4): ``not_configured``, ``unreadable`` (a stored secret cannot be read), ``insecure`` (login without
    encryption), ``address`` (not allowed or malformed), ``http`` (``status`` holds the answer), ``blocked``, ``tls``, ``timeout``, ``dns``,
    ``refused``, ``unreachable``, ``auth`` (login refused), ``rejected`` (the server refused sender or recipient), ``other``, and for the test of a
    form that points elsewhere than the saved settings (RV2): ``needs_secret`` (the stored password/key is not used for another target, type it),
    ``recipients`` (a malformed test recipient), ``recipients_many`` (more than five) and ``generic`` (any transport failure towards such a target, deliberately not told apart)."""

    def __init__(self, message: str = "", *, kind: str = "other", status: int | None = None):
        super().__init__(message)
        self.kind = kind
        self.status = status


_LABELS = {
    "host_offline": "Host nicht erreichbar",
    "cert_expiry": "Zertifikat läuft ab",
    "rule_drift": "Regel-Drift im Cluster",
    "revert_failed": "Rollback fehlgeschlagen",
    "blocklist_expiry": "Abgelaufene Sperre nicht aufgehoben",
    "guarded_change_attention": "Guarded Change: Rückbau nicht nachgewiesen oder Konflikt offen",
    "maintenance_unknown": "Wartungsergebnis unklar",
    "fleet_job_attention": "Plugin-Auftrag wartet auf eine Entscheidung",
    "carp_split_brain": "CARP-Zustand kritisch",
    "nat_drift": "NAT-Drift im Cluster",
    "network_drift": "Netzwerk-Abweichung im Cluster",
    "carp_auto_revert_failed": "CARP-Auto-Revert fehlgeschlagen",
    "scheduled_maintenance_failed": "Geplante Wartung nicht ausgeführt",
    "backup_stale": "Kein aktuelles Backup",
    "backup_offsite_failed": "Offsite-Backup fehlgeschlagen",
    "git_export_failed": "Git-Export fehlgeschlagen",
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
    "proxy_change_reverted": "Änderung an Adressen oder Ports zurückgenommen",
    "proxy_change_failed": "Zurücknehmen an Adressen oder Ports fehlgeschlagen",
    "approval_pending": "Freigabe-Antrag",
    "approvals_disabled": "Freigabepflicht ausgeschaltet",
    "alarm_muted": "Stummschaltung geändert",
    "rule_review_due": "Regel-Prüfung fällig",
    "rule_expiring": "Regel läuft ab",
    "rule_expiry_problem": "Regel-Ablauf nicht ausgeführt",
    "network_batch_partial": "Sammeländerung nicht sauber beendet",
    "dhcp_pool_exhausted": "DHCP-Bereich fast voll",
    "kea_ha_partner": "Kea-HA: Partner nicht erreichbar",
    "baseline_drift": "Abweichung von der Konfigurations-Basislinie",
    "report_not_sent": "Geplanter Bericht nicht versendet",
    "setting_api_damaged": "API der Firewall nach einer Tunable-Änderung gestört",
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
    if problem.problem_type in notification_i18n.BASELINE_TYPES:
        return notification_i18n.render_baseline(problem, transition, language)
    if problem.problem_type in notification_i18n.REPORT_TYPES:
        return notification_i18n.render_report_not_sent(problem, transition, language)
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


async def send_webhook(settings_row: NotificationSettings, problem: NotificationProblem, transition: str, *, signing_secret: str | None = None,
                       use_stored_secret: bool = True) -> None:
    """``signing_secret``: a secret typed into the form for a test (used once, never stored); without it the stored one signs.
    ``use_stored_secret=False`` (a test to an address other than the saved one, RV2-1): the stored key never signs, only a typed one."""
    if not settings_row.webhook_url:
        raise NotificationDeliveryError("Keine Webhook-URL konfiguriert", kind="not_configured")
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
    if signing_secret or (use_stored_secret and settings_row.webhook_signing_secret_set):
        secret = signing_secret or notification_secret_store.read_secret("webhook_signing_secret")
        if not secret:
            # Fail closed: silently sending an UNSIGNED message to a receiver that
            # was told to expect signatures would change the authentication
            # behaviour without anyone noticing.
            raise NotificationDeliveryError(
                "Signaturschlüssel für den Webhook ist konfiguriert, aber nicht lesbar – bitte neu setzen", kind="unreadable"
            )
        signature = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        headers["X-OPNexus-Signature"] = f"sha256={signature}"

    try:
        url_guard.validate_url(settings_row.webhook_url)
        await url_guard.ensure_resolved_safe(settings_row.webhook_url)
    except ValueError as exc:
        raise NotificationDeliveryError(f"Webhook-Adresse nicht erlaubt: {exc}", kind="address") from None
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
        raise NotificationDeliveryError(f"Webhook-Zustellung fehlgeschlagen ({reason})", kind=url_guard.failure_kind(exc),
                                        status=exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else None) from None


def _tls_context() -> ssl.SSLContext:
    """Verifying context (certificate chain AND hostname). smtplib's own default
    when no context is passed is an *unverifying* one — the connection would be
    encrypted but could be impersonated."""
    return runtime_settings.smtp_ssl_context()


def _send_email_sync(settings_row: NotificationSettings, subject: str, body: str, to: list[str] | None = None, html: str | None = None,
                     attachments: list[tuple[str, bytes, str]] | None = None, password_override: str | None = None,
                     use_stored_password: bool = True) -> None:
    password = password_override or (notification_secret_store.read_secret("smtp_password") if use_stored_password else None)
    authenticated = bool(settings_row.smtp_username and ((settings_row.smtp_password_set and use_stored_password) or password_override))
    if authenticated and not password:
        raise NotificationDeliveryError("SMTP-Passwort ist konfiguriert, aber nicht lesbar – bitte neu setzen", kind="unreadable")
    if authenticated and settings_row.smtp_security == "none" and not settings.allow_insecure_smtp_auth:
        raise NotificationDeliveryError(
            "SMTP-Anmeldung ohne Verschlüsselung ist deaktiviert – STARTTLS oder SSL/TLS wählen", kind="insecure"
        )
    message = EmailMessage()
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=False)
    message["Message-ID"] = make_msgid(domain=(settings_row.smtp_from_address or "").rpartition("@")[2] or "opnexus.invalid")
    message["From"] = settings_row.smtp_from_address
    message["To"] = ", ".join(to if to is not None else settings_row.smtp_to_addresses)
    message.set_content(body)
    if html:
        message.add_alternative(html, subtype="html")      # text/plain stays the first part: a reader that cannot show HTML shows the text
    for filename, data, content_type in attachments or []:
        maintype, _, subtype = content_type.partition("/")
        message.add_attachment(data, maintype=maintype, subtype=subtype or "octet-stream", filename=filename)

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


async def ensure_smtp_target_safe(host: str, port: int) -> None:
    """The address guard of the webhook for a mail server (RV2-2): the name must resolve, and none of its addresses may be loopback, link-local,
    unspecified, multicast or a cloud metadata service. Raises NotificationDeliveryError (``blocked``, or ``dns`` when it does not resolve)."""
    try:
        await url_guard.checked_addresses(host, port)
    except ValueError:
        raise NotificationDeliveryError("SMTP-Adresse nicht erlaubt", kind="blocked") from None
    except OSError:
        raise NotificationDeliveryError("SMTP-Name nicht auflösbar", kind="dns") from None


def _email_failure_kind(exc: BaseException) -> str:
    """The cause class of a failed SMTP delivery (see NotificationDeliveryError.kind)."""
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "auth"
    if isinstance(exc, smtplib.SMTPConnectError):
        return "unreachable"
    if isinstance(exc, (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused, smtplib.SMTPDataError, smtplib.SMTPResponseException)):
        return "rejected"
    if isinstance(exc, ssl.SSLError) or isinstance(exc, smtplib.SMTPNotSupportedError):
        return "tls"
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        return "timeout"
    if isinstance(exc, socket.gaierror):
        return "dns"
    if isinstance(exc, ConnectionRefusedError):
        return "refused"
    if isinstance(exc, (OSError, smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError)):
        return "unreachable"
    return "other"


async def send_email(settings_row: NotificationSettings, subject: str, body: str, *, to: list[str] | None = None, html: str | None = None,
                     attachments: list[tuple[str, bytes, str]] | None = None, password: str | None = None,
                     use_stored_password: bool = True) -> None:
    """Sends one message. Without ``to`` it goes to the notification recipients of the settings (the alarms). A scheduled report (1.47, A-8) names its own
    recipients in ``to`` and adds an HTML part (``html``; the plain text stays the first part) and attachments ``(file name, bytes, "type/subtype")``."""
    if not settings_row.smtp_host or not settings_row.smtp_from_address or not (settings_row.smtp_to_addresses if to is None else to):
        raise NotificationDeliveryError("SMTP-Konfiguration unvollständig", kind="not_configured")
    try:
        await asyncio.to_thread(_send_email_sync, settings_row, subject, body, to, html, attachments, password, use_stored_password)
    except NotificationDeliveryError:
        raise
    except (OSError, smtplib.SMTPException) as exc:
        raise NotificationDeliveryError(f"E-Mail-Zustellung fehlgeschlagen: {exc}", kind=_email_failure_kind(exc)) from exc
