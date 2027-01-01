from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.db_url import normalize_database_url


class Settings(BaseSettings):
    @property
    def allowed_origins(self) -> list[str]:
        return [o.strip().rstrip("/") for o in self.frontend_origin.split(",") if o.strip()]

    @property
    def gui_site_origins(self) -> list[str]:
        return [o.strip().rstrip("/") for o in self.opnexus_gui_sites.split(",") if o.strip()]

    def gui_origin_conflicts(self) -> list[str]:
        """Slot origins of the GUI gateway that are also listed in FRONTEND_ORIGIN.
        Such an origin would get CORS with credentials and pass the Sec-Fetch-Site
        exception — a firewall GUI could then read OPNexus' API. Startup is refused."""
        allowed = {o.lower() for o in self.allowed_origins}
        return [o for o in self.gui_site_origins if o.lower() in allowed]

    database_url: str = (
        "postgresql+asyncpg://opnexus:opnexus@postgres:5432/opnexus"
    )

    @field_validator("database_url")
    @classmethod
    def _quote_database_password(cls, value: str) -> str:
        return normalize_database_url(value)

    # ── Schema migrations (app/migrate.py) ────────────────────────────
    # Vor jeder Migration an einer bestehenden Datenbank wird per pg_dump
    # ein Sicherheits-Backup abgelegt (dasselbe Volume wie der
    # postgres-backup-Service). Schlägt es fehl, wird NICHT migriert.
    migration_backup_dir: str = "/backups"
    # Nur für Entwicklung/Notfall: Backup überspringen.
    skip_migration_backup: bool = False
    migration_backup_keep: int = 5

    # ── IDS/IPS profiles (app/services/ids_deploy_service.py, 1.47 B-3) ──
    # How long an applied IDS/IPS change stays open for confirmation; unconfirmed it is taken back (the general window of 180 s is shorter than apply + start + check).
    ids_confirm_window_seconds: int = 600

    # ── Capacity check before an alias rollout (app/services/capacity_check.py, R19) ──
    # From this share of the firewall's table-entry limit on, the alias preview shows the numbers (a hint, never a block).
    capacity_warn_percent: int = 80

    # ── Network comparison of an HA cluster (app/services/network_drift_service.py, P2-02) ──
    # A difference that only lies on the receiver of the HA config sync is "sync pending" and silent; after this many hours it alarms.
    network_sync_grace_hours: int = 24

    # ── Kea HA alarm (app/services/notification_checks.py, 1.45 K4) ──
    # "Kea HA: partner not reachable" opens when a node of a Kea HA pair has been cut off from its partner for this many minutes (by the lines of its own Kea log).
    kea_ha_alarm_enabled: bool = True
    ha_auto_sync_clusters: list[str] = []      # 1.46: clusters whose changes OPNexus syncs to the partner itself (Settings > Operation); none by default
    kea_ha_alarm_minutes: int = 5

    # ── Configuration baseline (app/services/baseline_drift_service.py, 1.47 A-4) ──
    # The alarm "Deviation from the configuration baseline" opens from this level up: 1 low, 2 medium, 3 high. What lies below is shown on the page, without an alarm.
    baseline_alarm_min_level: int = 2

    # ── Name and address sampler (app/services/naming_sampler.py, P2-08) ──
    # Every five minutes: pool usage of the DHCP services and the Unbound sums, as numbers only (never a lease). Settings › Operation.
    naming_sampler_enabled: bool = True
    # A DHCP pool that is this full (percent) in two samples in a row raises the alarm `dhcp_pool_exhausted`; it closes five points below.
    dhcp_pool_alarm_percent: int = 90

    # ── Update check (app/services/update_check_service.py) ───────────
    # Release-Feed im Format von GitHub/Forgejo `releases/latest`, z. B.
    #   https://api.github.com/repos/<owner>/<repo>/releases/latest
    #   https://git.example.com/api/v1/repos/<owner>/<repo>/releases/latest
    # Leer = die Funktion ist aus: OPNexus macht dann KEINE ausgehende
    # Anfrage. Gesendet wird nur ein GET mit User-Agent "OPNexus/<Version>",
    # keine Instanz- oder Nutzerdaten.
    update_check_url: str = ""
    update_check_interval_hours: int = 12
    # Registry der Release-Images (OPNEXUS_IMAGE_REPO). Leer = OPNexus wird lokal aus dem
    # Quellcode gebaut; dann gibt es keine Updates per Klick (nur der Hinweis in den Einstellungen).
    opnexus_image_repo: str = ""

    # ── Heartbeat (app/services/heartbeat_service.py) ──────────────────
    # Optionale Adresse eines externen Überwachers (healthchecks-Stil, ntfy, Uptime Kuma Push …). OPNexus ruft sie
    # nach jedem erfolgreichen Prüfzyklus der Benachrichtigungen per GET auf: bleibt der Aufruf aus, ist OPNexus
    # ausgefallen oder kommt nicht mehr an seine Datenbank. Nur https://, die Adresse wird nie protokolliert.
    # Leer = aus.
    heartbeat_url: str = ""

    # ── Hochverfügbarkeit (docs/HA-H2-DESIGN.md; von `opnexus ha init` in der .env gepflegt) ──
    # Name dieses Knotens (/api/health meldet ihn) und LAN-Adresse des Partners für den Wächter im Leader-Gate
    # (app/leader.py). Beides leer = keine HA.
    ha_node: str = ""
    ha_peer_ip: str = ""
    ha_peer_port: int = 443  # HTTPS port of the partner's proxy (its PROXY_HTTPS_PORT)
    ha_vip: str = ""  # shown in the HA card only

    # ── Updates aus dem Webinterface (app/services/updater_client.py) ─────
    # Optionaler Updater-Container (Compose-Profil "updater"). Das Backend hat
    # nie Zugriff auf den Docker-Socket; es reicht nur "aktualisieren" /
    # "zurückrollen" an diesen Dienst weiter, authentifiziert mit dem Token,
    # den der Updater in sein Zustands-Volume schreibt.
    updater_url: str = "http://updater:8080"
    updater_token_file: str = "/updater/token"

    # Cookies now carry the session, so this can no longer be a bare "*"
    # (the Fetch spec forbids credentialed requests against a wildcard
    # response) — see main.py's allow_origin_regex. Default only matches
    # localhost/127.0.0.1 on the compose-default frontend port, i.e. local
    # dev out of the box. A real deployment reachable under any other
    # hostname MUST set FRONTEND_ORIGIN instead (see below) — a bare
    # port-only regex would accept a credentialed cross-site request from
    # *any* host serving on that port.
    cors_origin_regex: str = r"^https?://(localhost|127\.0\.0\.1):3100$"
    # Exact origin (scheme://host[:port], no trailing slash) of the
    # deployed frontend, e.g. "https://opnexus.example.com". When set,
    # this replaces cors_origin_regex entirely with an exact match — set
    # it for any non-localhost deployment.
    # Several origins may be given comma-separated, e.g. when OPNexus is
    # reachable both by IP and by name: "https://10.0.0.5,https://opnexus.lan".
    frontend_origin: str = ""
    opnsense_secret_dir: str = "/data/opnsense-secrets"
    # Management overlay (WireGuard hub in the optional `wg-hub` container, see services/overlay_service.py).
    overlay_dir: str = "/data/overlay"
    overlay_proxy_url: str = "http://wg-hub:8888"
    # Lab only: allow an http:// endpoint for offsite backups (credentials in the clear).
    allow_insecure_offsite: bool = False
    opnsense_backup_dir: str = "/data/opnsense-backups"
    # Git export of the backups (1.47 A-11, services/git_export_service.py): where the repository lives. Empty = a directory below the backup volume
    # (``<opnsense_backup_dir>/_git-export``: the only place the backend may write besides /tmp, and the name is no host id).
    git_export_dir: str = ""
    opnsense_timeout: float = 10.0
    # Firewall API credentials are sent as HTTP Basic auth. Plain http://
    # addresses are therefore refused (on create AND on every request) unless
    # this is switched on — only meant for isolated lab setups.
    allow_insecure_firewall_urls: bool = False

    # ── Auth ──────────────────────────────────────────────────────────
    admin_username: str = "admin"
    # Empty → bootstrap_admin() generates one and logs it once.
    admin_password: str = ""
    session_lifetime: int = 60 * 60 * 24 * 30  # 30 days, seconds
    # No TLS termination in front of this tool by default (see README) —
    # a Secure cookie would just never be sent. Set to true once HTTPS is
    # in place.
    cookie_secure: bool = False
    login_max_attempts: int = 5
    login_ip_max_attempts: int = 20
    login_window_seconds: int = 300
    login_lockout_seconds: int = 300
    # Two optional sign-in rules, both off by default. They are set in the web interface (Settings > Sign-in, app/runtime_settings.py);
    # docker-compose.yml does not pass them in as server variables.
    session_idle_timeout: int = 0   # seconds without user input after which a browser session ends; 0 = off
    require_second_factor: bool = False   # local accounts without a second factor may only set one up
    # Off by default: request.client.host is the actual TCP peer, safe to
    # trust with no proxy in front. Behind a reverse proxy (see README's
    # "Produktivbetrieb"), that peer is the proxy itself, collapsing every
    # real client onto one IP for the login-throttle bucket — set this to
    # true ONLY when the proxy is trusted to always set or append to
    # X-Forwarded-For itself (every proxy setup in the README's example
    # does). Only the LAST entry of that header is used (app.client_address). Never enable this if the app is reachable directly (no
    # proxy) — any client could then spoof the header to dodge the
    # per-IP lockout entirely.
    trust_proxy_headers: bool = False

    # ── GUI gateway (1.27, optional container "gui-gateway") ─────────
    # Slot origins the gateway is served on, comma-separated, e.g.
    # "https://192.0.2.10:9441,https://192.0.2.10:9442". Empty = feature unavailable.
    opnexus_gui_sites: str = ""
    # Shared secret between backend and gateway for /internal/gui/* (at least
    # 32 characters). Empty = the internal endpoints answer 404.
    gui_gateway_token: str = ""

    # ── Deploy lockout protection ────────────────────────────────────
    deploy_confirm_window_seconds: int = 180
    # 1.48: how many firewalls a rule or alias rollout writes to at the same time (1 = one after the other, as before)
    deploy_parallel_firewalls: int = 8
    # 1.47 B-2a: firewall accounts that the guard of the firewall accounts protects like the account OPNexus itself uses (monitoring, another tool's API user), comma separated
    fw_accounts_protected: str = ""

    # ── Notifications ─────────────────────────────────────────────────
    # Infra-only knobs (deployment concerns); delivery config itself
    # (webhook URL, SMTP settings, per-event toggles, poll interval) is
    # admin-editable via NotificationSettings — see app/models/notification.py.
    notification_secret_dir: str = "/data/notification-secrets"
    totp_secret_dir: str = "/data/totp-secrets"
    # Floor against an admin setting an absurdly low poll interval, which
    # would hammer both real firewalls with live status/cert/rule-drift
    # calls every cycle.
    notification_poll_min_interval_seconds: int = 60
    notification_smtp_timeout_seconds: float = 10.0
    # SMTP over SSL/STARTTLS always verifies the server certificate and host
    # name against the container's trust store. A mail server with a private
    # CA needs that CA's PEM file mounted and referenced here.
    smtp_ca_file: str = ""
    # Sending SMTP credentials over an unencrypted connection (security "none")
    # is refused unless this is switched on explicitly.
    allow_insecure_smtp_auth: bool = False

    # ── Log ingest ────────────────────────────────────────────────────
    # Floor against an admin setting an absurdly low poll interval — same
    # rationale as notification_poll_min_interval_seconds, but for the
    # digest-based firewall-log ingest loop (see log_ingest_service.py).
    # A single GET per enabled host per cycle, so a lower floor than
    # notifications' is acceptable — this is the same call the log page
    # already makes on-demand today, just automated.
    log_poll_min_interval_seconds: int = 10
    # File system whose free space pauses the firewall-log ingest when it runs low (services/disk_guard.py).
    disk_guard_path: str = "/"

    # ── IPsec VPN management ────────────────────────────────────────────
    # Pre-shared-key secrets, one file per tunnel id — same convention as
    # opnsense_secret_dir above, see ipsec_psk_store.py.
    ipsec_psk_secret_dir: str = "/data/ipsec-psk-secrets"

    # ── OpenVPN instance management ─────────────────────────────────────
    # Static-key (tls-auth/tls-crypt hardening) key material, one file per
    # instance id — same convention as ipsec_psk_secret_dir above, see
    # openvpn_key_store.py.
    openvpn_key_secret_dir: str = "/data/openvpn-key-secrets"

    # ── WireGuard tunnel management ─────────────────────────────────────
    # Server private key + optional per-peer pre-shared key, both stored
    # one-file-per-tunnel-id under this directory — same convention as
    # ipsec_psk_secret_dir/openvpn_key_secret_dir above, see
    # wireguard_key_store.py.
    wireguard_key_secret_dir: str = "/data/wireguard-key-secrets"

    # ── Rule observation (usage counters + change history of the live rules) ─
    # Two read-only GETs per enabled firewall per cycle (searchRule, ruleStats). The interval is an operator
    # setting (env RULE_OBSERVE_INTERVAL_SECONDS); it can not go below the floor, which keeps a typo from
    # polling every firewall in a tight loop.
    rule_observe_interval_seconds: int = 900
    rule_observe_min_interval_seconds: int = 60

    # ── Resource monitoring ──────────────────────────────────────────────
    # Fixed interval, no admin-editable settings row/UI for this — v1
    # deliberately kept minimal (see resource_monitor_service.py).
    resource_poll_interval_seconds: int = 60
    resource_sample_retention_days: int = 30
    # Every sample is kept this long; older ones are thinned to one per 15 minutes until the retention above removes them.
    resource_sample_detail_days: int = 7

    # ── Trust-Store + ACME certificate management ────────────────────────
    # Private-key material for action="import" ManagedCertificate rows,
    # one file per entity id — same convention as ipsec_psk_secret_dir
    # above, see cert_key_store.py.
    cert_key_secret_dir: str = "/data/cert-key-secrets"
    # External-Account-Binding HMAC for AcmeAccount rows, one file per
    # entity id — see acme_secret_store.py.
    acme_secret_dir: str = "/data/acme-secrets"

    # env_ignore_empty: Compose passes unset variables as "" ("${X:-}"); they must mean "not set", so the value from
    # the web interface (app/runtime_settings.py) applies and a number field does not fail to parse.
    model_config = SettingsConfigDict(case_sensitive=False, env_ignore_empty=True)


settings = Settings()
