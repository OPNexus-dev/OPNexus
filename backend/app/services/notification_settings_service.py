from sqlalchemy.ext.asyncio import AsyncSession

from app.models.notification import NotificationSettings
from app.schemas.notification import NotificationSettingsUpdate
from app.services import edit_version, notification_secret_store, secret_target_guard
from app.singleton import get_or_create

_SINGLETON_ID = 1


async def get_settings(db: AsyncSession) -> NotificationSettings:
    return await get_or_create(db, NotificationSettings)


# The values of the settings form that are copied as they are (the rest of update_settings handles language and secrets).
SIMPLE_FIELDS = [
    "webhook_enabled", "webhook_url",
    "email_enabled", "smtp_host", "smtp_port", "smtp_security", "smtp_username",
    "smtp_from_address", "smtp_to_addresses",
    "host_offline_enabled", "cert_expiring_enabled", "rule_drift_enabled",
    "revert_failed_enabled", "maintenance_unknown_enabled", "carp_health_enabled", "nat_drift_enabled",
    "network_drift_enabled", "carp_auto_revert_failed_enabled", "scheduled_maintenance_failed_enabled", "backup_failed_enabled", "compliance_alerts_enabled",
    "gateway_down_enabled", "resource_threshold_enabled", "service_down_enabled", "rollout_problems_enabled", "api_rights_enabled", "ha_alerts_enabled",
    "server_disk_enabled", "server_disk_threshold_pct", "rule_lifecycle_enabled", "approval_requests_enabled", "baseline_drift_enabled", "report_problems_enabled",
    "gateway_loss_threshold_pct", "gateway_delay_threshold_ms", "disk_threshold_pct", "memory_threshold_pct",
    "swap_threshold_pct", "load_per_cpu_threshold", "alert_confirm_samples", "resource_confirm_samples",
    "service_watchlist",
    "poll_interval_seconds",
]


def version_of(row: NotificationSettings) -> str:
    """What the settings form edits (not the gateway mute list, which has its own control, nor timestamps); the two secrets
    count as hashes."""
    values = {field: getattr(row, field) for field in SIMPLE_FIELDS}
    return edit_version.version_of(**values, language=row.language, webhook_secret=edit_version.secret_mark("webhook_signing_secret"),
                                   smtp_secret=edit_version.secret_mark("smtp_password"))


def _refuse_kept_secrets(row: NotificationSettings, payload: NotificationSettingsUpdate) -> None:
    """The stored SMTP password / signing key are kept only for the target they were saved for (late review M1; the test button has the same rule):
    a save that moves the target without typing the secret again is refused, nothing is changed."""
    new_url = row.webhook_url if payload.webhook_url is None else payload.webhook_url.strip() or None
    secret_target_guard.refuse_kept_secret(
        "webhook", target_changed=bool(new_url) and not secret_target_guard.same_url(new_url, row.webhook_url),
        secret_stored=row.webhook_signing_secret_set, typed=bool(payload.webhook_signing_secret), cleared=payload.clear_webhook_signing_secret)
    host = row.smtp_host if payload.smtp_host is None else payload.smtp_host.strip() or None
    user = row.smtp_username if payload.smtp_username is None else payload.smtp_username.strip() or None
    port = row.smtp_port if payload.smtp_port is None else payload.smtp_port
    security = row.smtp_security if payload.smtp_security is None else payload.smtp_security
    moved = (not secret_target_guard.same_text(host, row.smtp_host) or port != row.smtp_port or security != row.smtp_security
             or (user or "") != (row.smtp_username or ""))
    # the password only goes out together with a user name: without one there is nothing that could be handed over
    secret_target_guard.refuse_kept_secret(
        "smtp", target_changed=moved and bool(user), secret_stored=row.smtp_password_set, typed=bool(payload.smtp_password), cleared=payload.clear_smtp_password)


async def update_settings(db: AsyncSession, payload: NotificationSettingsUpdate) -> NotificationSettings:
    row = await get_settings(db)
    await edit_version.check(db, payload.expected_version, version_of(row), "notification", None)
    _refuse_kept_secrets(row, payload)

    for field in SIMPLE_FIELDS:
        value = getattr(payload, field)
        if value is not None:
            setattr(row, field, value)

    if payload.language is not None:
        row.language = None if payload.language == "auto" else payload.language

    if payload.clear_webhook_signing_secret:
        notification_secret_store.delete_secret("webhook_signing_secret")
        row.webhook_signing_secret_set = False
    elif payload.webhook_signing_secret is not None:
        notification_secret_store.save_secret("webhook_signing_secret", payload.webhook_signing_secret)
        row.webhook_signing_secret_set = True

    if payload.clear_smtp_password:
        notification_secret_store.delete_secret("smtp_password")
        row.smtp_password_set = False
    elif payload.smtp_password is not None:
        notification_secret_store.save_secret("smtp_password", payload.smtp_password)
        row.smtp_password_set = True

    await db.commit()
    return row
