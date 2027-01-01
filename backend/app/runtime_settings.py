"""Settings an admin changes in the web interface instead of the .env (Settings › Betrieb).

One registry for every tunable that is safe to change while OPNexus runs. The value in effect is, in this order:
1. the environment variable, if the spec names one and it is set to a non-empty value ("vom Server festgelegt": a
   scripted installation stays in control, the UI shows the value read-only);
2. the value saved in the web interface (table ``runtime_settings``; secrets in the notification secret store);
3. the built-in default (the attribute of ``app.config.settings``).

Reads are synchronous (``value(key)``) from a cache that every backend process refreshes every few seconds
(``refresh_loop``), so a leader and a standby agree within that time and hot paths (login, every firewall call) do
not touch the database. A save refreshes the cache of the saving process at once.

What deliberately stays in the .env: addresses and TLS of OPNexus itself (a wrong value there locks everyone out of
the very interface that would fix it), the database credentials, the first admin account, the container switches
(Compose profiles) and the escape hatches (ALLOW_INSECURE_*, OPNEXUS_RUN_AS_ROOT).
"""
import asyncio
import logging
import os
import ssl
from dataclasses import dataclass
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import SessionLocal
from app.models.runtime_setting import RuntimeSetting
from app.services import notification_secret_store, url_guard

logger = logging.getLogger(__name__)

REFRESH_SECONDS = 15
_MAX_PEM = 65536
_MAX_LIST = 200


@dataclass(frozen=True)
class Spec:
    key: str
    group: str            # security | operation | monitoring | notifications | integrations (UI sections)
    kind: str             # int | float | bool | secret_url | pem
    attr: str             # attribute of app.config.settings holding the default (and the env value, via pydantic)
    unit: str = ""        # shown next to the field: seconds | minutes | hours | days | count
    minimum: float | None = None
    maximum: float | None = None
    scale: int = 1        # stored/shown in `unit`; the code reads value * scale (days -> seconds)
    env: str | None = None
    off_below: int | None = None   # 0 means "off"; any other value has to be at least this


SPECS: list[Spec] = [
    # Security
    Spec("session_lifetime_days", "security", "int", "session_lifetime", "days", 1, 365, scale=86400),
    Spec("login_max_attempts", "security", "int", "login_max_attempts", "count", 3, 50),
    Spec("login_ip_max_attempts", "security", "int", "login_ip_max_attempts", "count", 5, 500),
    Spec("login_window_seconds", "security", "int", "login_window_seconds", "seconds", 60, 3600),
    Spec("login_lockout_seconds", "security", "int", "login_lockout_seconds", "seconds", 60, 86400),
    # Optional, both off by default (services/auth_service.py): the idle timeout of browser sessions and the mandatory second factor
    Spec("session_idle_timeout_minutes", "security", "int", "session_idle_timeout", "minutes", 0, 1440, scale=60, off_below=5),
    Spec("require_second_factor", "security", "bool", "require_second_factor"),
    # Operation
    Spec("deploy_confirm_window_seconds", "operation", "int", "deploy_confirm_window_seconds", "seconds", 60, 1800),
    # 1.48: firewalls a rule or alias rollout works on at once; 1 = one after the other, the way it was before (the way out if something misbehaves)
    Spec("deploy_parallel_firewalls", "operation", "int", "deploy_parallel_firewalls", "count", 1, 8),
    Spec("opnsense_timeout", "operation", "float", "opnsense_timeout", "seconds", 5, 120),
    # 1.47 B-3: the confirmation window of an IDS/IPS change. It is longer than the general one: applying takes up to 28 s (51 000 rules), Suricata needs up to 90 s to start
    # and the reachability check runs for its own 60 to 900 s before "confirm" is allowed.
    Spec("ids_confirm_window_seconds", "operation", "int", "ids_confirm_window_seconds", "seconds", 300, 1800),
    Spec("migration_backup_keep", "operation", "int", "migration_backup_keep", "count", 1, 50),
    Spec("capacity_warn_percent", "operation", "int", "capacity_warn_percent", "percent", 50, 99),
    # 1.46: the HA pairs (cluster names) whose DNS, DHCP and Kea changes OPNexus carries to the partner itself right after they are applied on the sync source.
    # Default: none. A list of names (kind "list"): the page offers one tick per cluster.
    Spec("ha_auto_sync_clusters", "operation", "list", "ha_auto_sync_clusters"),
    # P2-08: the sampler of DHCP pool usage and Unbound sums (default on) and the fill level that raises the alarm `dhcp_pool_exhausted`
    Spec("naming_sampler_enabled", "monitoring", "bool", "naming_sampler_enabled"),
    Spec("dhcp_pool_alarm_percent", "monitoring", "int", "dhcp_pool_alarm_percent", "percent", 50, 99),
    # Monitoring
    Spec("resource_poll_interval_seconds", "monitoring", "int", "resource_poll_interval_seconds", "seconds", 30, 3600),
    Spec("resource_sample_retention_days", "monitoring", "int", "resource_sample_retention_days", "days", 1, 365),
    Spec("resource_sample_detail_days", "monitoring", "int", "resource_sample_detail_days", "days", 1, 365),
    Spec("rule_observe_interval_seconds", "monitoring", "int", "rule_observe_interval_seconds", "seconds", 60, 86400),
    # No env lock: Compose passes UPDATE_CHECK_INTERVAL_HOURS=12 when unset (it must: the backend before 1.34 cannot
    # parse an empty value, and a rollback runs that backend with the new compose file), so the variable cannot tell
    # "set by the admin" from "default". It stays the default; the web interface may override it.
    Spec("update_check_interval_hours", "monitoring", "int", "update_check_interval_hours", "hours", 1, 168),
    # Notifications (Settings > Notifications)
    Spec("network_sync_grace_hours", "notifications", "int", "network_sync_grace_hours", "hours", 1, 168),
    # 1.45 K4: the alarm "Kea HA: partner not reachable" (on/off) and how long a node may be cut off from its partner before it opens
    Spec("kea_ha_alarm_enabled", "notifications", "bool", "kea_ha_alarm_enabled"),
    Spec("kea_ha_alarm_minutes", "notifications", "int", "kea_ha_alarm_minutes", "minutes", 1, 1440),
    # 1.47 A-4: from which level a deviation from the configuration baseline raises an alarm (1 low, 2 medium, 3 high)
    Spec("baseline_alarm_min_level", "notifications", "int", "baseline_alarm_min_level", "", 1, 3),
    # Integrations
    Spec("heartbeat_url", "integrations", "secret_url", "heartbeat_url", env="HEARTBEAT_URL"),
    Spec("smtp_ca_pem", "integrations", "pem", "smtp_ca_file", env="SMTP_CA_FILE"),
    Spec("notification_smtp_timeout_seconds", "integrations", "float", "notification_smtp_timeout_seconds", "seconds",
         5, 120),
]
BY_KEY = {s.key: s for s in SPECS}

# Saved values (numbers as stored, in the spec's unit; secrets and PEM as text). Missing key = not saved.
_cache: dict[str, Any] = {}


class SettingError(ValueError):
    def __init__(self, key: str, reason: str):
        super().__init__(reason)
        self.key = key
        self.reason = reason


def _secret_name(key: str) -> str:
    return f"runtime-{key}"


def from_server(spec: Spec) -> bool:
    if spec.env and os.environ.get(spec.env, "").strip():
        return True
    # Text settings default to "": a non-empty value can only come from the server (env, parsed by pydantic).
    return spec.kind in ("secret_url", "pem") and bool(str(getattr(settings, spec.attr) or "").strip())


def _default(spec: Spec) -> Any:
    raw = getattr(settings, spec.attr)
    if spec.kind == "list":
        return list(raw)
    if spec.kind in ("int", "float") and spec.scale != 1:
        return type(raw)(raw / spec.scale) if spec.kind == "float" else int(raw // spec.scale)
    return raw


def shown(spec: Spec) -> tuple[Any, str]:
    """(value in the spec's unit, source): source is server | ui | default."""
    if from_server(spec):
        return _default(spec), "server"
    if spec.key in _cache:
        return _cache[spec.key], "ui"
    return _default(spec), "default"


def value(key: str) -> Any:
    """The value the code uses (numbers multiplied by the spec's scale)."""
    spec = BY_KEY[key]
    if from_server(spec) or spec.key not in _cache:
        return getattr(settings, spec.attr)  # tests monkeypatch settings; the env is already parsed into it
    raw = _cache[spec.key]
    if spec.kind == "int":
        return int(raw) * spec.scale
    if spec.kind == "float":
        return float(raw) * spec.scale
    if spec.kind == "bool":
        return raw is True
    return raw


# ── validation ───────────────────────────────────────────────────────────

def is_reset(raw: Any) -> bool:
    """None or a blank text sets a setting back to its default."""
    return raw is None or (isinstance(raw, str) and not raw.strip())


def validate(spec: Spec, raw: Any) -> Any:
    if spec.kind == "bool":
        if not isinstance(raw, bool):
            raise SettingError(spec.key, "Bitte Ja oder Nein angeben")
        return raw
    if spec.kind in ("int", "float"):
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise SettingError(spec.key, "Bitte eine Zahl angeben")
        if spec.kind == "int" and int(raw) != raw:
            raise SettingError(spec.key, "Bitte eine ganze Zahl angeben")
        number = int(raw) if spec.kind == "int" else float(raw)
        if (spec.minimum is not None and number < spec.minimum) or (spec.maximum is not None and number > spec.maximum):
            raise SettingError(spec.key, f"Erlaubt ist {spec.minimum:g} bis {spec.maximum:g}")
        if spec.off_below is not None and 0 < number < spec.off_below:
            raise SettingError(spec.key, f"Nur 0 (aus) oder mindestens {spec.off_below} ist möglich")
        return number
    if spec.kind == "list":
        if not isinstance(raw, list) or len(raw) > _MAX_LIST or any(not isinstance(x, str) or not x.strip() or len(x) > 120 for x in raw):
            raise SettingError(spec.key, "Bitte eine Liste von Namen angeben")
        return sorted({x.strip() for x in raw})
    if not isinstance(raw, str):
        raise SettingError(spec.key, "Bitte Text angeben")
    text = raw.strip()
    if spec.kind == "secret_url":
        try:
            url = url_guard.validate_url(text, max_length=2000)
        except ValueError as exc:
            raise SettingError(spec.key, str(exc)) from None
        if not url.startswith("https://"):
            raise SettingError(spec.key, "Die Adresse muss mit https:// beginnen")
        return url
    if spec.kind == "pem":
        if len(text) > _MAX_PEM or "-----BEGIN CERTIFICATE-----" not in text:
            raise SettingError(spec.key, "Bitte ein CA-Zertifikat im PEM-Format einfügen")
        try:
            ssl.create_default_context(cadata=text)
        except (ssl.SSLError, ValueError):
            raise SettingError(spec.key, "Das Zertifikat ist nicht lesbar") from None
        return text
    raise SettingError(spec.key, "Unbekannte Einstellung")


# ── storage ──────────────────────────────────────────────────────────────

async def load(db: AsyncSession) -> dict[str, Any]:
    rows = (await db.scalars(select(RuntimeSetting))).all()
    fresh: dict[str, Any] = {}
    for row in rows:
        spec = BY_KEY.get(row.key)
        if spec is None:
            continue  # a setting a newer version knew about; keep the row, ignore it
        if spec.kind == "secret_url":
            secret = notification_secret_store.read_secret(_secret_name(spec.key))
            if secret:
                fresh[spec.key] = secret
        elif row.value is not None:
            fresh[spec.key] = row.value
    return fresh


async def refresh(db: AsyncSession | None = None) -> None:
    global _cache
    if db is not None:
        _cache = await load(db)
        return
    async with SessionLocal() as session:
        _cache = await load(session)


async def first_read(attempts: int = 5, pause: float = 1.0) -> bool:
    """The read before serving. The optional sign-in rules are off as long as nothing was read, so a failure is tried again a few
    times; it never holds the start up for good (refresh_loop goes on trying)."""
    for attempt in range(1, attempts + 1):
        try:
            await asyncio.wait_for(refresh(), 10)
            return True
        except Exception:
            if attempt == attempts:
                # a replica whose schema is older than this code (standby updated first) has no such table yet
                logger.warning("Settings from the web interface not readable, defaults apply until the next attempt", exc_info=True)
            else:
                await asyncio.sleep(pause)
    return False


async def refresh_loop() -> None:
    while True:
        await asyncio.sleep(REFRESH_SECONDS)
        try:
            await refresh()
        except Exception as exc:
            logger.warning("Settings could not be re-read (%s)", type(exc).__name__)


async def save(db: AsyncSession, values: dict[str, Any], actor: str) -> list[str]:
    """Validates everything first, then writes; None resets a setting to its default. Returns the changed keys."""
    clean: dict[str, Any] = {}
    for key, raw in values.items():
        spec = BY_KEY.get(key)
        if spec is None:
            raise SettingError(key, "Unbekannte Einstellung")
        if from_server(spec):
            raise SettingError(key, f"Wird vom Server festgelegt ({spec.env} in der .env)")
        clean[key] = None if is_reset(raw) else validate(spec, raw)
    for key, val in clean.items():
        spec = BY_KEY[key]
        if val is None:
            await db.execute(delete(RuntimeSetting).where(RuntimeSetting.key == key))
            if spec.kind == "secret_url":
                notification_secret_store.delete_secret(_secret_name(key))
            continue
        stored = val
        if spec.kind == "secret_url":
            notification_secret_store.save_secret(_secret_name(key), val)
            stored = None  # the database only knows that it is set
        await db.execute(
            insert(RuntimeSetting).values(key=key, value=stored, updated_by=actor)
            .on_conflict_do_update(index_elements=["key"], set_={"value": stored, "updated_by": actor})
        )
    await db.commit()
    await refresh(db)
    return sorted(clean)


def version() -> str:
    """R23: a fingerprint of everything Settings > Operation shows. A pasted secret address counts as a hash only."""
    from app.services import edit_version
    items = []
    for spec in SPECS:
        val, source = shown(spec)
        if spec.kind == "secret_url":
            val = edit_version.secret_mark(_secret_name(spec.key)) if not from_server(spec) else bool(val)
        items.append([spec.key, source, val])
    return edit_version.version_of(items=items)


def describe() -> list[dict]:
    out = []
    for spec in SPECS:
        val, source = shown(spec)
        item = {"key": spec.key, "group": spec.group, "kind": spec.kind, "unit": spec.unit,
                "min": spec.minimum, "max": spec.maximum, "default": None, "source": source,
                "env": spec.env if source == "server" else None}
        if spec.kind == "secret_url":
            item["value"] = None
            item["is_set"] = bool(val)
        elif spec.kind == "pem":
            item["value"] = val if source != "server" else None  # an env value is a path, not the certificate
            item["is_set"] = bool(val)
        else:
            item["value"] = val
            item["default"] = _default(spec)
        out.append(item)
    return out


# ── consumers ────────────────────────────────────────────────────────────

def smtp_ssl_context() -> ssl.SSLContext:
    """Trust for the mail server (and the TLS syslog of the audit export): the system store plus the private CA from
    SMTP_CA_FILE or the certificate pasted in the web interface."""
    spec = BY_KEY["smtp_ca_pem"]
    if from_server(spec):
        return ssl.create_default_context(cafile=settings.smtp_ca_file)
    pem = _cache.get(spec.key)
    return ssl.create_default_context(cadata=pem) if pem else ssl.create_default_context()
