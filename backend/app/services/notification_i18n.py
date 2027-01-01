"""Language of the notification texts (e-mail, webhook "subject"/"message", ntfy, Gotify, Telegram, Teams, Matrix).

German is the source language of the texts the checks produce. English is produced here from lookup tables, so the
checks stay as they are and the machine-readable parts stay stable:

* the webhook's ``context`` object keeps its (German) keys and values — receivers parse it;
* only the human text changes: subject, message body, the key names printed in the body and the sentences in it.

Anything the tables do not know (prose that comes from other services, e.g. the reason a rollout paused) is passed
through unchanged, so a message is never lost because of a missing translation. ``tests/test_notification_i18n.py``
fails when a hint literal in the checks has no English text.
"""
import re
from contextvars import ContextVar

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

LANGUAGES = ("de", "en")
DEFAULT_LANGUAGE = "de"  # what render_message uses when nobody set a language (and what every message used to be)

_current: ContextVar[str] = ContextVar("notification_language", default=DEFAULT_LANGUAGE)


def current() -> str:
    return _current.get()


def set_current(language: str):
    """Returns the token for ``reset_current``. Asyncio tasks copy the context when they are created, so a language set
    before the delivery tasks are started is seen by all of them and by nothing else."""
    return _current.set(language if language in LANGUAGES else DEFAULT_LANGUAGE)


def reset_current(token) -> None:
    _current.reset(token)


async def effective_language(db: AsyncSession, configured: str | None) -> str:
    """The setting wins ("de"/"en"). Automatic (NULL): the language the oldest administrator account saved —
    that is what an existing installation has been reading all along — and English if nobody ever chose."""
    if configured in LANGUAGES:
        return configured
    from app.models.preferences import UserPreferences
    from app.models.user import AdminUser
    row = await db.scalar(
        select(UserPreferences.language)
        .join(AdminUser, AdminUser.id == UserPreferences.user_id)
        .where(AdminUser.role == "admin")
        .order_by(AdminUser.created_at)
        .limit(1)
    )
    return row if row in LANGUAGES else "en"


LABELS_EN = {
    "host_offline": "Host not reachable",
    "cert_expiry": "Certificate expiring",
    "rule_drift": "Rule drift in the cluster",
    "revert_failed": "Rollback failed",
    "blocklist_expiry": "Expired block not lifted",
    "guarded_change_attention": "Guarded Change: rollback not proven or conflict open",
    "maintenance_unknown": "Maintenance result unclear",
    "fleet_job_attention": "Plugin job waits for a decision",
    "carp_split_brain": "CARP state critical",
    "nat_drift": "NAT drift in the cluster",
    "network_drift": "Network deviation in the cluster",
    "carp_auto_revert_failed": "CARP auto-revert failed",
    "scheduled_maintenance_failed": "Scheduled maintenance not executed",
    "backup_stale": "No current backup",
    "backup_offsite_failed": "Offsite backup failed",
    "git_export_failed": "Git export failed",
    "compliance_finding": "Security finding",
    "gateway_down": "Gateway disturbed",
    "resource_threshold": "Resource threshold exceeded",
    "service_down": "Service down",
    "api_rights_missing": "API privileges missing",
    "server_disk": "OPNexus server disk almost full",
    "rollout_paused": "Rollout stopped",
    "rollout_start_failed": "Rollout not started automatically",
    "ha_standby_down": "High availability: standby is not replicating",
    "ha_replication_lag": "High availability: replication lag",
    "ha_slot_retention": "High availability: replication slot",
    "ha_sync_stale": "High availability: secrets sync outdated",
    "ha_split_brain": "High availability: two primaries (split brain)",
    "ha_agent_down": "High availability: agent not responding",
    "proxy_change_reverted": "Change of addresses or ports reverted",
    "proxy_change_failed": "Reverting a change of addresses or ports failed",
    "approval_pending": "Approval request",
    "approvals_disabled": "Approval duty switched off",
    "alarm_muted": "Mute changed",
    "rule_review_due": "Rule review due",
    "rule_expiring": "Rule expiring",
    "rule_expiry_problem": "Rule expiry not carried out",
    "network_batch_partial": "Batch change did not end cleanly",
    "dhcp_pool_exhausted": "DHCP pool almost full",
    "kea_ha_partner": "Kea HA: partner not reachable",
    "baseline_drift": "Deviation from the configuration baseline",
    "report_not_sent": "Scheduled report not sent",
    "setting_api_damaged": "Firewall API disturbed after a tunable change",
    "test": "Test notification",
}

RESOLVED_EN = "resolved"

# A problem whose mute has just ended is announced with this line (1.46, notification_mute_service); the English side is in VALUES_EN / KEYS_EN.
MUTE_ENDED_KEY = "stumm_beendet"
MUTE_ENDED_TEXT = "Die Stummschaltung ist abgelaufen, das Problem ist weiterhin offen."

# Names of the lines in the message body (the context keys). Keys that are already English stay as they are.
KEYS_EN = {
    "hinweis": "hint", "knoten": "node", "zustand": "state", "grund": "reason", "seit": "since",
    "schwelle_prozent": "threshold_percent", "schwelle": "threshold", "ressource": "resource", "dauer": "duration",
    "zurueckgehalten_mb": "retained_mb", "obergrenze_mb": "limit_mb", "zielversion": "target_version",
    "wert_prozent": "value_percent", "wert": "value", "welle": "wave", "verzug_s": "lag_s", "verzug_mb": "lag_mb",
    "termin": "scheduled_for", "schweregrad": "severity", "rolle_partner": "partner_role", "regeln": "rules",
    "paketverlust_prozent": "packet_loss_percent", "latenz_ms": "latency_ms", "letzter_abgleich": "last_sync",
    "lesezugriff": "read_access", "endpunkt": "endpoint", "fehlendes_recht": "missing_privilege",
    "gesamt_gb": "total_gb", "dauer_min": "duration_min", "schwelle_min": "threshold_min",
    "stumm_beendet": "mute_ended",
    "adressen": "addresses", "versuche": "attempts",
    # the checks of monitor_checks and the compliance / disk checks write these in German (live test B, F9)
    "werte": "values", "dienst": "service", "befund": "finding", "beispiele": "examples", "belegt_prozent": "used_percent", "frei_gb": "free_gb",
}

# Whole values (hints, states, labels, severities).
VALUES_EN = {
    "Dies ist eine Testbenachrichtigung von OPNexus.": "This is a test notification from OPNexus.",
    "Die Firewall zeigt nach dem Schreiben nicht den erwarteten Inhalt": "After writing, the firewall does not show the expected content",
    "Eine unbestätigte Änderung an der Sperrliste ist auf dieser Firewall noch offen": "An unconfirmed change of the block list is still open on this firewall",
    "Eine abgelaufene Sperre ließ sich auf dieser Firewall nicht aufheben, die Adresse ist dort weiter gesperrt. OPNexus versucht es weiter. Unter Sperrliste und beim Alias OPNexus_Blocklist nachsehen; ein offener oder fehlgeschlagener Rollout muss zuerst erledigt werden.":
        "An expired block could not be lifted on this firewall, the address is still blocked there. OPNexus keeps trying. Look at the block list and at the alias OPNexus_Blocklist; an open or failed rollout has to be settled first.",
    MUTE_ENDED_TEXT: "The mute has ended and the problem is still open.",
    'Guarded Change: Frist überschritten, Rückbau auf der Firewall nicht nachgewiesen. Firewall prüfen (fremde Konfigurationssperre? nicht erreichbar?).': 'Guarded Change: deadline passed, rollback on the firewall not proven. Check the firewall (foreign configuration lock? unreachable?).',
    'Guarded Change: Konflikt oder Fehlschlag wartet auf nachgewiesene manuelle Auflösung; die Schreibsperre der Firewall bleibt bis dahin.': "Guarded Change: conflict or failure waits for a verified manual resolution; the firewall's write lock stays until then.",
    'Guarded Change: ohne Nachweis freigegeben, Firewall antwortet nicht. Schreibsperre bleibt bis zum Abgleich mit dem Firewall-Journal.': "Guarded Change: released without proof, the firewall does not answer. The write lock stays until the firewall journal is reconciled.",
    'Guarded Change: späterer Firewall-Alarm, Schutzzustand nicht nachgewiesen. Schreibsperre bis zur erneuten Prüfung durch die Firewall.': "Guarded Change: later firewall alarm, protection state not proven. Write lock until the firewall verifies it again.",
    'Guarded Change: späterer Firewall-Alarm (nur Hinweis).': "Guarded Change: later firewall alarm (notice only).",
    # rule order / cleanup
    "Reihenfolge: Das automatische Zurücksetzen einer verschobenen Regel ist fehlgeschlagen. Die Reihenfolge auf der Firewall prüfen und in OPNexus erneut zurücknehmen.":
        "Order: automatically resetting a moved rule failed. Check the order on the firewall and revert it again in OPNexus.",
    "Bereinigung: Die Regel konnte nicht automatisch zurückgesetzt werden und ist möglicherweise noch geändert. Auf der Firewall prüfen und in OPNexus „Erneut zurücknehmen“ wählen.":
        "Cleanup: the rule could not be reset automatically and may still be changed. Check the firewall and choose \"Retry reset\" in OPNexus.",
    "Bereinigung: Das automatische Zurücknehmen ist fehlgeschlagen. Zustand der Firewall prüfen.":
        "Cleanup: the automatic reset failed. Check the state of the firewall.",
    "Bereinigung nur teilweise ausgeführt (oder das Anwenden ist fehlgeschlagen). Bestätigen ist gesperrt; jetzt zurücknehmen oder die automatische Rücknahme am Fristende abwarten.":
        "Cleanup only partly executed (or applying failed). Confirming is blocked; reset now or wait for the automatic reset at the end of the window.",
    "Bereinigung: Der Ausgang beim Löschen/Wiederherstellen ist unklar. Mit „Erneut prüfen“ nachlesen.":
        "Cleanup: the outcome of deleting/restoring is unclear. Use \"Check again\" to find out.",
    # server disk
    "Platz schaffen (z. B. alte Images mit 'docker image prune', Log-Obergrenze unter Einstellungen › Log-Erfassung senken) oder die Platte vergrößern. Läuft sie voll, bleibt die Datenbank stehen.":
        "Free up space (e.g. old images with 'docker image prune', lower the log limit under Settings › Log intake) or enlarge the disk. If it fills up, the database stops.",
    # DHCP pool (P2-08)
    "Der Adressbereich ist fast voll: neue Geräte bekommen bald keine Adresse mehr. Den Bereich vergrößern, einen weiteren anlegen oder die alten Leases prüfen.":
        "The address pool is almost full: new devices will soon get no address. Enlarge the pool, add another one or check the old leases.",
    # a tunable broke the API (1.47 B-5)
    "Die API der Firewall antwortet nach einer Tunable-Änderung nicht mehr richtig und OPNexus konnte sie nicht zurücknehmen. An der Konsole: System ▸ Einstellungen ▸ Tunables, die Zeile des Tunables löschen (oder den alten Wert eintragen) und anwenden, oder 'sysctl <Name>=<alter Wert>' ausführen. Die Sicherung vor der Änderung steht in OPNexus.":
        "The firewall's API no longer answers correctly after a tunable change and OPNexus could not take it back. At the console: System ▸ Settings ▸ Tunables, delete the row of the tunable (or enter the old value) and apply, or run 'sysctl <name>=<old value>'. The backup from before the change is in OPNexus.",
    # Kea HA (1.45 K4)
    "Das Kea-HA-Paar arbeitet ohne Partner: fällt auch diese Firewall aus, gibt es kein DHCP mehr. Den Partner und die Verbindung zwischen den beiden Kea-Diensten prüfen (Peer-Adresse und -Port).":
        "The Kea HA pair is running without its partner: if this firewall fails too, there is no DHCP any more. Check the partner and the connection between the two Kea services (peer address and port).",
    # network deviation: sync pending for too long (1.46)
    "Der Partner hat die Änderung noch nicht bekommen: OPNsense gleicht nur ab, wenn jemand den Abgleich auslöst. In OPNexus unter Netzwerk › Abgleich oder auf der DNS-Seite „Jetzt mit dem Partner abgleichen“ wählen.":
        "The partner has not received the change yet: OPNsense only syncs when somebody starts the sync. In OPNexus choose \"Sync with the partner now\" under Network › Compare or on the DNS page.",
    # Git export of the backups (1.47 A-11): the fixed sentences of git_export_service.MESSAGES_DE
    "Die neueste Sicherung dieser Firewall ist keine lesbare OPNsense-Konfiguration und wurde nicht exportiert.":
        "The newest backup of this firewall is not a readable OPNsense configuration and was not exported.",
    "Der Export dieser Firewall wurde gestoppt: in der bereinigten Konfiguration steckt noch etwas, das wie ein Geheimnis aussieht. Es wurde nichts geschrieben und nichts übertragen.":
        "The export of this firewall was stopped: the cleaned configuration still holds something that looks like a secret. Nothing was written and nothing was sent.",
    "Der Git-Export konnte die Änderung dieser Firewall nicht ins Repository schreiben. Speicherplatz und Rechte des Datenverzeichnisses prüfen.":
        "The Git export could not write the change of this firewall to the repository. Check the disk space and the permissions of the data directory.",
    "Das Programm git fehlt im Backend-Image: der Git-Export kann nicht laufen.": "The git program is missing in the backend image: the Git export cannot run.",
    "Das Repository des Git-Exports lässt sich nicht anlegen oder öffnen. Speicherplatz und Rechte des Datenverzeichnisses prüfen.":
        "The repository of the Git export cannot be created or opened. Check the disk space and the permissions of the data directory.",
    "Die Übertragung an das Remote-Repository ist an der Anmeldung gescheitert. Zugangsdaten und Rechte des Zugangs prüfen.":
        "Sending to the remote repository failed at the login. Check the credentials and the rights of the account.",
    "Das Remote-Repository hat die Übertragung abgelehnt, weil es Commits enthält, die dieses Repository nicht kennt. Ein leeres Repository als Ziel verwenden.":
        "The remote repository refused the push because it holds commits this repository does not know. Use an empty repository as the target.",
    "Das Remote-Repository ist nicht erreichbar. Adresse, Netzwerk und Zertifikat prüfen.": "The remote repository cannot be reached. Check the address, the network and the certificate.",
    "Die Übertragung an das Remote-Repository ist fehlgeschlagen.": "Sending to the remote repository failed.",
    # services
    "Dienst läuft nicht mehr; absichtlich gestoppt? Dann aus der Überwachungsliste nehmen.":
        "The service is no longer running; stopped on purpose? Then remove it from the watch list.",
    # high availability
    "Der Standby streamt nicht mehr: 'opnexus ha status' zeigt, warum. Nach einem Wechsel den alten Primär mit 'opnexus ha resync' zurückholen.":
        "The standby is no longer streaming: 'opnexus ha status' shows why. After a switch, bring the old primary back with 'opnexus ha resync'.",
    "Bei einem Wechsel in dieser Lücke gehen Änderungen verloren. Netz und Platte des Standbys prüfen.":
        "A switch during this gap loses changes. Check the standby's network and disk.",
    "Firewall-Zugänge und 2FA-Geheimnisse neuer Objekte fehlen am Standby. Agent (Updater-Container, Log ha-timer.log) bzw. Cron und SSH prüfen ('opnexus ha sync' von Hand).":
        "Firewall credentials and 2FA secrets of new objects are missing on the standby. Check the agent (updater container, log ha-timer.log) or cron and SSH ('opnexus ha sync' by hand).",
    "Ohne den Agenten (Updater-Container) gehen Übernahme im Browser, Geheimnis-Abgleich und VIP-Nachführung nicht. 'docker compose ps updater ha-gate' prüfen, Port 8445 zwischen den Knoten.":
        "Without the agent (updater container) takeover in the browser, secrets sync and VIP follow-up do not work. Check 'docker compose ps updater ha-gate', port 8445 between the nodes.",
    "Der Partner läuft ohne Fencing als zweiter Primär; sein Wächter hat die Hintergrunddienste gestoppt. Partner anhalten und mit 'opnexus ha resync' neu aufbauen, bevor Änderungen verloren gehen.":
        "The partner runs as a second primary without fencing; its watchdog has stopped the background services. Stop the partner and rebuild it with 'opnexus ha resync' before changes are lost.",
    "Standby neu aufbauen: am Standby 'opnexus ha resync'.": "Rebuild the standby: run 'opnexus ha resync' on the standby.",
    "Der Standby holt WAL nicht ab. Bei Überschreiten der Obergrenze geht der Slot verloren und der Standby muss neu aufgebaut werden.":
        "The standby is not fetching WAL. If the limit is exceeded the slot is lost and the standby has to be rebuilt.",
    "kein Walsender": "no WAL sender",
    # addresses and ports of OPNexus (1.48)
    "keine Bestätigung von der neuen Adresse": "no confirmation from the new address",
    "Prüfung fehlgeschlagen": "the check failed",
    "Updater neu gestartet": "the updater was restarted",
    "An der Konsole prüfen: docker compose logs proxy, dann 'opnexus proxy status'.":
        "Check at the console: docker compose logs proxy, then 'opnexus proxy status'.",
    "fehlt": "missing",
    "verloren (Obergrenze überschritten)": "lost (limit exceeded)",
    # states and labels
    "fehlt auf einem Knoten": "missing on a node",
    "Einstellungen weichen ab": "settings differ",
    "keine aktuellen Messwerte": "no current measurements",
    "Gateway offline": "Gateway offline",
    "Arbeitsspeicher": "Memory",
    "CPU-Last (pro Thread)": "CPU load (per thread)",
    "kritisch": "critical", "hoch": "high", "mittel": "medium", "niedrig": "low", "Hinweis": "note",
}

# The object label of the network deviation alarm ("DHCP-Bereich <key>", see notification_checks._NETWORK_LABELS): German -> English.
_NETWORK_OBJECTS_EN = {
    "Schnittstelle": "Interface", "VLAN": "VLAN", "Virtuelle IP": "Virtual IP", "Gateway": "Gateway", "Route": "Route",
    "DNS-Eintrag": "DNS entry", "DHCP-Host": "DHCP host", "DHCP-Subnetz": "DHCP subnet", "DHCP-Reservierung": "DHCP reservation",
    "DHCP-Bereich": "DHCP range", "DHCP-Dienst": "DHCP service", "DNS-Weiterleitung": "DNS forward",
    "Kea-HA": "Kea HA",
}
_NETWORK_OBJECT_RE = re.compile(r"^(" + "|".join(re.escape(k) for k in sorted(_NETWORK_OBJECTS_EN, key=len, reverse=True)) + r") ")

# Parts inside longer values (applied in order).
_SUBSTITUTIONS_EN = [
    (_NETWORK_OBJECT_RE, lambda m: _NETWORK_OBJECTS_EN[m.group(1)] + " "),
    (re.compile(r"^Sync steht seit über (\d+) h aus$"), r"sync pending for over \1 h"),
    (re.compile(r"^Festplatte "), "Disk "),
    (re.compile(r"^(.+) \(Firewall-Zeit\)$"), r"\1 (firewall time)"),
    (re.compile(r"\bPaketverlust\b"), "Packet loss"),
    (re.compile(r"\bLatenz\b"), "Latency"),
    (re.compile(r'^Dem API-Benutzer fehlt das Recht, (.+) zu lesen \(OPNsense-Berechtigung "(.+)"\)\. Alarme, die darauf beruhen, können nicht auslösen\.$'),
     r'The API user lacks the privilege to read \1 (OPNsense privilege "\2"). Alarms based on it cannot fire.'),
]


def label(problem_type: str, language: str, german_labels: dict) -> str:
    if language == "en":
        return LABELS_EN.get(problem_type) or german_labels.get(problem_type, problem_type)
    return german_labels.get(problem_type, problem_type)


def key_name(key: str, language: str) -> str:
    return KEYS_EN.get(key, key) if language == "en" else key


# Lines that are a sentence of their own: the text is written without the name of its key ("message: This is a test ..." read like a form field).
SENTENCE_KEYS = frozenset({"message", MUTE_ENDED_KEY})
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_ISO_TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d")


def _readable_time(value: str) -> str:
    """'2026-12-06T14:30:00+00:00' -> '2026-12-06 14:30 UTC' (any offset is converted; a time without an offset is shown as it is)."""
    from datetime import datetime, timezone
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return value
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if moment.tzinfo else value


def body_line(key: str, value, language: str) -> str | None:
    """One line of the message body for one context entry, None = not shown. The webhook's ``context`` is not changed by this: receivers still
    get every key and value as they were. Here only the human text is tidied: technical ids (a UUID under a key `*_id`) are left out, a list reads "a, b", a
    time reads "2026-12-06 14:30 UTC", a sentence stands without its key."""
    if value in (None, "", []):
        return None
    technical = key.endswith(("_id", "_ids"))
    if technical and isinstance(value, str) and _UUID.match(value):
        return None
    if isinstance(value, (list, tuple)):
        if technical and all(isinstance(item, str) and _UUID.match(item) for item in value):
            return None
        if all(isinstance(item, (str, int, float)) and not isinstance(item, bool) for item in value):
            value = ", ".join(str(item) for item in value)
    elif isinstance(value, str) and _ISO_TIME.match(value):
        value = _readable_time(value)
    text = value_text(value, language)
    return str(text) if key in SENTENCE_KEYS else f"{key_name(key, language)}: {text}"


def value_text(value, language: str):
    """The text of one line's value; non-text values (numbers, lists …) are not touched."""
    if language != "en" or not isinstance(value, str):
        return value
    if value in VALUES_EN:
        return VALUES_EN[value]
    result = value
    for pattern, replacement in _SUBSTITUTIONS_EN:
        result = pattern.sub(replacement, result)
    return result


# ── Four-eyes approval (R18): the two problem types are rendered from codes, not from stored prose ─────────────────

APPROVAL_TYPES = ("approval_pending", "approvals_disabled")

_KIND_NAMES = {
    "rule": ("Regel", "Rule"), "alias": ("Alias", "Alias"), "port_forward": ("Port-Forward", "Port forward"),
    "one_to_one": ("1:1-NAT", "1:1 NAT"), "npt": ("NPTv6", "NPTv6"), "category": ("Kategorie", "Category"), "fw_group": ("Firewall-Gruppe", "Firewall group"), "fw_account": ("Firewall-Konto", "Firewall account"), "outbound_nat": ("Outbound-NAT", "Outbound NAT"),
    "hierarchy_rule": ("Hierarchie-Regel", "Hierarchy rule"), "hierarchy_group": ("Hierarchie-Gruppe", "Hierarchy group"),
    "ipsec": ("IPsec-Tunnel", "IPsec tunnel"), "openvpn": ("OpenVPN-Instanz", "OpenVPN instance"), "wireguard": ("WireGuard-Tunnel", "WireGuard tunnel"),
    "certificate": ("Zertifikat", "Certificate"), "acme_account": ("ACME-Konto", "ACME account"), "acme_request": ("ACME-Zertifikat", "ACME certificate"),
    "network": ("Netzwerkänderung", "Network change"), "network_batch": ("Sammeländerung", "Batch change"), "rule_order": ("Regelreihenfolge", "Rule order"),
    "ha_sync": ("HA-Konfigurationsabgleich", "HA config sync"), "ids_profile": ("IDS/IPS-Profil", "IDS/IPS profile"), "dhcp_lease": ("DHCP-Lease", "DHCP lease"),
}
_ACTION_NAMES = {
    "deploy": ("ausrollen", "deploy"), "remove": ("von der Firewall entfernen", "remove from the firewall"), "undo": ("zurücknehmen", "undo"), "delete": ("löschen", "delete"),
    "push": ("übertragen", "push"), "register": ("registrieren", "register"), "sign": ("signieren", "sign"), "reassert": ("Reihenfolge durchsetzen", "enforce the order"),
    "move": ("verschieben", "move"), "execute": ("ausführen", "execute"), "restart": ("jetzt auslösen", "trigger now"),
}
_OUTCOME = {  # outcome -> (German, English): what became of a request
    "executed": ("ausgeführt", "executed"), "failed": ("ausgeführt, aber fehlgeschlagen", "executed, but failed"),
    "rejected": ("abgelehnt", "rejected"), "withdrawn": ("zurückgezogen", "withdrawn"),
    "stale": ("überholt", "superseded"), "expired": ("abgelaufen", "expired"), "closed": ("erledigt", "closed"),
}
_BY = {"executed": ("ausgeführt von", "executed by"), "failed": ("ausgeführt von", "executed by"), "rejected": ("abgelehnt von", "rejected by"),
       "withdrawn": ("zurückgezogen von", "withdrawn by")}
_REASON = {
    "approvals_disabled": ("die Freigabepflicht wurde ausgeschaltet", "the approval duty was switched off"),
    "requester_changed": ("das Konto des Antragstellers wurde geändert", "the requester's account was changed"),
    "account_reset": ("das Konto des Antragstellers wurde zurückgesetzt", "the requester's account was reset"),
    "token_revoked": ("der API-Token des Antragstellers wurde widerrufen", "the requester's API token was revoked"),
    "outcome_unknown": ("der Ausgang ist unklar", "the outcome is unclear"),
}


_WEAKENED = {   # what a settings change took away from the duty (approval_policy.weakenings): (German, English)
    "mode_lowered": ("sie gilt für weniger Firewalls (alle -> ausgewählte)", "it covers fewer firewalls (all -> selected)"),
    "hosts_removed": ("Firewalls wurden aus der Auswahl genommen", "firewalls were removed from the selection"),
    "non_approvers": ("sie gilt nur noch für Konten ohne das Recht zu entscheiden", "it applies only to accounts that cannot decide"),
    "self_approval": ("Selbstfreigabe ist erlaubt (bei nur einem Freigeber)", "self-approval is allowed (with a single approver)"),
    # Q-1: the names of the areas follow in {areas} (see _AREA_NAMES); a message without them (should not happen) says it without the names
    "areas_removed": ("Arten von Änderungen wurden aus der Pflicht genommen: {areas}", "kinds of change were taken out of the duty: {areas}"),
}
# The areas of the four-eyes duty (approval_registry.APPROVAL_AREAS) as the settings page names them: (German, English). Every area has a name.
_AREA_NAMES = {
    "policy": ("Regeln, Aliase und NAT", "Rules, aliases and NAT"),
    "vpn": ("VPN", "VPN"),
    "certificates": ("Zertifikate", "Certificates"),
    "network": ("Netzwerk: Schnittstellen, DNS, DHCP", "Network: interfaces, DNS, DHCP"),
    "accounts": ("Benutzer und Gruppen der Firewalls", "Firewall accounts and groups"),
    "system": ("System: Tunables, Syslog, Cron", "System: tunables, syslog, cron"),
    "plugins": ("Plugins", "Plugins"),
    "ids": ("IDS/IPS", "IDS/IPS"),
}


def _pick(table: dict, key, language: str) -> str:
    pair = table.get(key)
    return pair[1 if language == "en" else 0] if pair else str(key or "")


def _approval_subject_label(problem_type: str, language: str) -> str:
    de, en = {"approval_pending": ("Freigabe-Antrag", "Approval request"), "approvals_disabled": ("Freigabepflicht ausgeschaltet", "Approval duty switched off")}[problem_type]
    return en if language == "en" else de


def _approval_what(context: dict, language: str) -> str:
    kind = _pick(_KIND_NAMES, context.get("object_kind"), language) or ("Änderung" if language == "de" else "Change")
    name = f" „{context['object_name']}“" if context.get("object_name") and language == "de" else (f' "{context["object_name"]}"' if context.get("object_name") else "")
    action = _pick(_ACTION_NAMES, context.get("action"), language)
    extra = ""
    if context.get("objects"):
        extra = f" (+{int(context['objects']) - 1} weitere)" if language == "de" else f" (+{int(context['objects']) - 1} more)"
    firewalls = ", ".join(context.get("firewalls") or [])
    on = (f" auf {firewalls}" if language == "de" else f" on {firewalls}") if firewalls else ""
    return f"{kind}{name}{extra}: {action}{on}" if action else f"{kind}{name}{extra}{on}"


def _stamp(value: str | None) -> str:
    """'2026-12-06T14:30:00+00:00' -> '2026-12-06 14:30 UTC' (anything else is shown as it is)."""
    if isinstance(value, str) and len(value) >= 16 and value[10] == "T":
        return f"{value[:10]} {value[11:16]} UTC"
    return value or ""


def render_approval(problem, transition: str, language: str) -> tuple[str, str]:
    """(subject, body) of the approval messages. The body has the shape of every other message (subject, empty line, lines). Only the
    object kind, name, firewalls, the requester and the comments of people are in it, never the stored call or its preview."""
    context = problem.context or {}
    de = language != "en"
    label = _approval_subject_label(problem.problem_type, language)
    if problem.problem_type == "approvals_disabled":
        weaker = context.get("switched_off") is False      # older messages have no such key: they were all "switched off"
        if weaker:
            label = "Freigabepflicht abgeschwächt" if de else "Approval duty weakened"
        subject = f"OPNexus: {label}"
        lines = [(("Die Freigabepflicht wurde abgeschwächt von" if de else "The approval duty was weakened by") if weaker else
                  ("Die Freigabepflicht wurde ausgeschaltet von" if de else "The approval duty was switched off by")) + f" {context.get('changed_by', '?')}"
                 + (f" ({_stamp(context.get('at'))})" if context.get("at") else "") + "."]
        for code in context.get("weakened") or []:
            if code in _WEAKENED:
                text = _pick(_WEAKENED, code, language)
                if "{areas}" in text:
                    names = ", ".join(_pick(_AREA_NAMES, a, language) for a in context.get("areas_removed") or [])
                    text = text.format(areas=names) if names else text.split(":")[0]
                lines.append(("Änderung: " if de else "Change: ") + text)
        if context.get("withdrawn"):
            lines.append(f"Offene Anträge zurückgezogen: {context['withdrawn']}" if de else f"Open requests withdrawn: {context['withdrawn']}")
        return subject, "\n".join([subject, "", *lines])

    what = _approval_what(context, language)
    if transition == "resolved":
        outcome = context.get("outcome") or "closed"
        subject = f"OPNexus: {label} {_pick(_OUTCOME, outcome, language)}"
        lines = [what]
        by = context.get("decided_by")
        if outcome in _BY and by:
            lines.append(f"{_pick(_BY, outcome, language)} {by}")
        if outcome == "stale":
            lines.append("Das Objekt wurde nach dem Antrag geändert." if de else "The object was changed after the request.")
        reason = context.get("close_reason")
        if outcome == "withdrawn" and reason in _REASON:
            lines.append(("Grund: " if de else "Reason: ") + _pick(_REASON, reason, language))
        if context.get("requested_by"):
            lines.append(("Antragsteller: " if de else "Requested by: ") + str(context["requested_by"]))
        if context.get("decision_comment"):
            lines.append(("Kommentar zur Entscheidung: " if de else "Decision comment: ") + str(context["decision_comment"]))
        return subject, "\n".join([subject, "", *lines])

    subject = f"OPNexus: {'Neuer Freigabe-Antrag' if de else 'New approval request'}"
    head = (f"Neuer Antrag: {what}, von {context.get('requested_by', '?')}" if de else f"New request: {what}, from {context.get('requested_by', '?')}")
    if context.get("expires_at"):
        head += f", läuft ab {_stamp(context['expires_at'])}" if de else f", expires {_stamp(context['expires_at'])}"
    lines = [head]
    if context.get("comment"):
        lines.append(("Kommentar: " if de else "Comment: ") + str(context["comment"]))
    return subject, "\n".join([subject, "", *lines])


# ── Mutes (P12 M-2): "somebody muted / un-muted a firewall", rendered from the audit entry ──────────────────────────────────────────────────

def render_mute(problem, language: str) -> tuple[str, str]:
    context = problem.context or {}
    de = language != "en"
    muted = context.get("action") == "muted"
    firewall = context.get("host_name") or "?"
    label = ("Stummschaltung gesetzt" if muted else "Stummschaltung aufgehoben") if de else ("Mute set" if muted else "Mute lifted")
    subject = f"OPNexus: {label}"
    head = (f"{context.get('by', '?')} hat die Meldungen der Firewall {firewall} " + ("stummgeschaltet" if muted else "wieder eingeschaltet")) if de else (
        f"{context.get('by', '?')} " + ("muted" if muted else "lifted the mute of") + f" the alarms of firewall {firewall}")
    lines = [head + (f" ({_stamp(context.get('at'))})." if context.get("at") else ".")]
    if muted and context.get("until"):
        lines.append(("Bis: " if de else "Until: ") + _stamp(str(context["until"])))
    types = context.get("problem_types") or []
    lines.append(("Alarmarten: " if de else "Alarm types: ") + (", ".join(label_of(t, language) for t in types) if types else ("alle" if de else "all")))
    if context.get("reason"):
        lines.append(("Grund: " if de else "Reason: ") + str(context["reason"]))
    return subject, "\n".join([subject, "", *lines])


def label_of(problem_type: str, language: str) -> str:
    """The label of an alarm type in the language of the message (the German source table lives in notification_delivery)."""
    from app.services import notification_delivery
    return label(problem_type, language, notification_delivery._LABELS)


# ── Rule lifecycle (R22): review due, expiry near, expiry problem. Rendered from codes, like the approval messages ─────────────────────

LIFECYCLE_TYPES = ("rule_review_due", "rule_expiring", "rule_expiry_problem")

_LIFECYCLE_REASON = {   # the reason codes of the expiry job (services/rule_lifecycle_service.py): (German, English)
    "already_disabled": ("die Regel war schon überall ausgeschaltet", "the rule was already switched off everywhere"),
    "never_deployed": ("die Regel war nie ausgerollt, nur der Entwurf wurde ausgeschaltet", "the rule was never rolled out, only the draft was switched off"),
    "open_deployment": ("eine Änderung der Regel wartet noch auf Bestätigung oder Rollback", "a change of the rule still waits for confirmation or a rollback"),
    "draft_differs": ("der Entwurf weicht von dem ab, was auf den Firewalls liegt (eine ungeprüfte Änderung würde mit ausgerollt)",
                      "the draft differs from what is on the firewalls (an unreviewed change would be rolled out with it)"),
    "retained_target": ("die Regel ist auf einer Firewall noch aktiv, die kein Ziel mehr ist", "the rule is still active on a firewall that is no longer a target"),
    "missing_variable": ("für eine Variable der Regel fehlt auf einer Firewall der Wert", "a variable of the rule has no value on a firewall"),
    "maintenance": ("eine Wartung läuft", "a maintenance operation is running"),
    "cleanup": ("eine Regel-Bereinigung ist offen", "a rule cleanup is open"),
    "unreachable": ("eine Firewall war nicht erreichbar oder nicht prüfbar", "a firewall could not be reached or checked"),
    "management_path": ("das Ausschalten könnte den Weg abschneiden, auf dem OPNexus oder ein Administrator die Firewall erreicht",
                        "switching the rule off could cut the way OPNexus or an administrator reaches the firewall"),
    "inconsistent": ("Schnittstelle oder Alias bedeuten auf den Firewalls nicht dasselbe", "interface or alias differ between the firewalls"),
    "write_failed": ("das Ausschalten auf der Firewall ist fehlgeschlagen (kein neuer Versuch; ein offenes Rückrollen übernimmt OPNexus)",
                     "switching the rule off on the firewall failed (no new attempt; OPNexus takes back anything still open)"),
    "verify_failed": ("die Prüfung nach dem Ausschalten war nicht sauber; die Änderung wurde nicht bestätigt und wird zurückgenommen",
                      "the check after switching off was not clean; the change was not confirmed and is taken back"),
    "interrupted": ("der Ablauf wurde unterbrochen (OPNexus wurde beendet oder umgeschaltet) und konnte nicht sicher beendet werden",
                    "the run was interrupted (OPNexus was stopped or switched over) and could not be finished safely"),
    "missed": ("der Ablauf lag zu weit zurück (der Regel-Lebenszyklus war ausgeschaltet oder OPNexus lief nicht) und wird nicht nachgeholt",
               "the expiry lay too far back (the rule lifecycle was off or OPNexus was not running) and is not made up for"),
    "disabled_host": ("die Regel ist auf einer deaktivierten Firewall noch aktiv", "the rule is still active on a disabled firewall"),
}


def _lifecycle_name(context: dict, de: bool) -> str:
    name = context.get("name") or ("(ohne Namen)" if de else "(no name)")
    return f"„{name}“" if de else f'"{name}"'


def _lifecycle_reason(code, language: str) -> str:
    return _pick(_LIFECYCLE_REASON, code, language) if code else ""


def render_lifecycle(problem, transition: str, language: str) -> tuple[str, str]:
    """(subject, body) of the three rule lifecycle messages. Only rule names, owners, tickets, dates, states and reason codes of the job."""
    context = problem.context or {}
    de = language != "en"
    label = {"rule_review_due": ("Regel-Prüfung fällig", "Rule review due"), "rule_expiring": ("Regel läuft ab", "Rule expiring"),
             "rule_expiry_problem": ("Regel-Ablauf nicht ausgeführt", "Rule expiry not carried out")}[problem.problem_type][0 if de else 1]
    if transition == "resolved":
        subject = f"OPNexus: {label} {'behoben' if de else RESOLVED_EN}"
        return subject, "\n".join([subject, "", *( [_lifecycle_name(context, de)] if context.get("name") else [])])
    subject = f"OPNexus: {label}"
    lines: list[str] = []
    if problem.problem_type == "rule_review_due":
        count = int(context.get("count") or 0)
        lines.append(f"{count} Regel(n) sind zur Prüfung fällig:" if de else f"{count} rule(s) are due for review:")
        for rule in context.get("rules") or []:
            owner = rule.get("owner")
            suffix = (f" ({'Besitzer' if de else 'owner'}: {owner})" if owner else "")
            lines.append(f"- {rule.get('name') or '?'}, {'fällig seit' if de else 'due since'} {rule.get('review_on', '')}{suffix}")
        if context.get("more"):
            lines.append(f"… und {context['more']} weitere" if de else f"… and {context['more']} more")
    elif problem.problem_type == "rule_expiring":
        name = _lifecycle_name(context, de)
        when = _stamp(context.get("expires_at"))
        if context.get("expired"):
            lines.append(f"Regel {name} ist abgelaufen ({when})." if de else f"Rule {name} has expired ({when}).")
        elif context.get("auto_disable"):
            lines.append(f"Regel {name} läuft am {when} ab und wird dann automatisch deaktiviert." if de
                         else f"Rule {name} expires on {when} and is then switched off automatically.")
        else:
            lines.append(f"Regel {name} läuft am {when} ab (nur Erinnerung, sie wird nicht automatisch deaktiviert)." if de
                         else f"Rule {name} expires on {when} (reminder only, it is not switched off automatically).")
        lines.append("Ablauf verschieben oder entfernen, falls die Regel weiter gebraucht wird." if de else "Move or remove the expiry if the rule is still needed.")
    else:
        name = _lifecycle_name(context, de)
        state = context.get("state")
        lines.append({"skipped": (f"Regel {name} wurde zum Ablauf nicht deaktiviert; OPNexus versucht es weiter.",
                                  f"Rule {name} was not switched off at its expiry; OPNexus keeps trying."),
                      "failed": (f"Regel {name} konnte zum Ablauf nicht deaktiviert werden; es gibt keinen neuen Versuch von selbst (in OPNexus „Erneut versuchen“).",
                                 f"Rule {name} could not be switched off at its expiry; there is no new attempt on its own (use \"Try again\" in OPNexus)."),
                      "missed": (f"Der Ablauf der Regel {name} wurde nicht ausgeführt.", f"The expiry of rule {name} was not carried out."),
                      "done": (f"Regel {name} wurde ausgeschaltet, ist aber nicht überall aus.", f"Rule {name} was switched off, but not everywhere.")
                      }.get(state, (f"Regel {name}: Ablauf nicht ausgeführt.", f"Rule {name}: expiry not carried out."))[0 if de else 1])
        reason = _lifecycle_reason(context.get("reason"), language)
        if reason:
            lines.append(("Grund: " if de else "Reason: ") + reason)
        if context.get("hosts"):
            lines.append(("Firewalls: " if de else "Firewalls: ") + ", ".join(context["hosts"]))
        if context.get("gave_up"):
            lines.append("Nach 24 Stunden aufgegeben." if de else "Given up after 24 hours.")
    if problem.problem_type != "rule_review_due" and context.get("owner"):
        lines.append(("Besitzer: " if de else "Owner: ") + str(context["owner"]))
    return subject, "\n".join([subject, "", *lines])


# ── Configuration baseline (1.47, A-4): a firewall deviates from its baseline. Rendered from codes, like the approval and lifecycle messages ──────────

BASELINE_TYPES = ("baseline_drift",)

_BASELINE_AREAS = {   # (German, English); the English names are those of config_sections.LABELS
    "system": ("System", "System"), "interfaces": ("Schnittstellen und Routing", "Interfaces and routing"), "rules": ("Firewall-Regeln", "Firewall rules"),
    "nat": ("NAT", "NAT"), "aliases": ("Aliase", "Aliases"), "unbound": ("Unbound-DNS", "Unbound DNS"), "dnsmasq": ("Dnsmasq", "Dnsmasq"),
    "kea": ("Kea-DHCP", "Kea DHCP"), "isc": ("ISC-DHCP und Router-Advertisements", "ISC DHCP and router advertisements"), "ipsec": ("IPsec", "IPsec"),
    "openvpn": ("OpenVPN", "OpenVPN"), "wireguard": ("WireGuard", "WireGuard"), "certs": ("Zertifikate und CAs", "Certificates and CAs"),
    "users": ("Benutzer und Gruppen", "Users and groups"), "hasync": ("HA-Sync", "HA sync"), "ids": ("IDS/IPS", "IDS/IPS"), "other": ("Sonstiges", "Other"),
}
_BASELINE_LEVELS = {"high": ("hoch", "high"), "medium": ("mittel", "medium"), "low": ("niedrig", "low")}
_BASELINE_COUNTS = (   # (key, German, English): "1 changed, 2 added"; participles, so no plural forms are needed
    ("changed", "geändert", "changed"), ("added", "hinzugekommen", "added"), ("removed", "entfernt", "removed"),
    ("reordered", "umsortiert", "reordered"), ("rekeyed", "mit neuer Kennung", "with a new identifier"))
_BASELINE_INTEGRITY = {
    "missing": ("Die Basislinien-Datei dieser Firewall fehlt.", "The baseline file of this firewall is missing."),
    "hash_mismatch": ("Die Basislinien-Datei dieser Firewall stimmt nicht mehr mit ihrer Prüfsumme überein.", "The baseline file of this firewall no longer matches its checksum."),
    "invalid": ("Die Basislinien-Datei dieser Firewall ist keine lesbare OPNsense-Konfiguration.", "The baseline file of this firewall is not a readable OPNsense configuration."),
}
_BASELINE_RESOLUTION = {
    "fixed": ("Der nächste Vergleich zeigt die Abweichung nicht mehr.", "The next comparison no longer shows the deviation."),
    "rebaselined": ("Eine neue Basislinie wurde übernommen.", "A new baseline was approved."),
    "baseline_ended": ("Die Basislinie wurde beendet.", "The baseline was ended."),
    "host_removed": ("Die Firewall wurde aus OPNexus entfernt.", "The firewall was removed from OPNexus."),
}


def _baseline_section_text(section: dict, de: bool) -> str:
    area = _BASELINE_AREAS.get(section.get("area"), (str(section.get("area")),) * 2)[0 if de else 1]
    level = _BASELINE_LEVELS.get(section.get("severity"), (str(section.get("severity")),) * 2)[0 if de else 1]
    parts = [f"{int(section[key])} {label_de if de else label_en}" for key, label_de, label_en in _BASELINE_COUNTS if section.get(key)]
    if section.get("truncated"):
        parts.append("Anzeige gekürzt" if de else "list cut")
    return f"{area} ({', '.join([level, *parts])})"


def render_baseline(problem, transition: str, language: str) -> tuple[str, str]:
    """(subject, body) of the baseline alarm. Only the firewall, who approved the baseline and when, and per area the level and counts: never a value, a
    name or a path with a key (the stored context holds none)."""
    context = problem.context or {}
    de = language != "en"
    label = "Abweichung von der Konfigurations-Basislinie" if de else "Deviation from the configuration baseline"
    host = context.get("host_name") or ("(unbekannt)" if de else "(unknown)")
    if transition == "resolved":
        subject = f"OPNexus: {label} {'behoben' if de else RESOLVED_EN}"
        lines = [host]
        reason = _BASELINE_RESOLUTION.get(context.get("resolution"))
        if reason:
            lines.append(reason[0 if de else 1])
        return subject, "\n".join([subject, "", *lines])
    subject = f"OPNexus: {label}"
    approved = _stamp(context.get("baseline_approved_at"))
    who = context.get("baseline_approved_by")
    since = ((f" (freigegeben {approved}" + (f" von {who}" if who else "") + ")") if de else (f" (approved {approved}" + (f" by {who}" if who else "") + ")")) if approved else ""
    lines: list[str] = []
    if context.get("code") == "baseline_integrity":
        lines.append(host)
        lines.append(_BASELINE_INTEGRITY.get(context.get("reason"), _BASELINE_INTEGRITY["invalid"])[0 if de else 1])
        lines.append("Ohne neue Basislinie ist kein Vergleich möglich." if de else "No comparison is possible until a new baseline is approved.")
    else:
        sections = "; ".join(_baseline_section_text(s, de) for s in context.get("sections") or [])
        lines.append((f"{host} weicht von seiner Basislinie ab{since}: {sections}." if de else f"{host} deviates from its baseline{since}: {sections}."))
        if context.get("synced_to"):
            lines.append(f"Auch auf {context['synced_to']} (per HA-Sync)." if de else f"Also on {context['synced_to']} (via HA sync).")
        if context.get("same_on"):
            lines.append(f"Gleich auf {context['same_on']}." if de else f"The same on {context['same_on']}.")
        lines.append("Die Änderung unter Monitoring › Basislinien prüfen; ist sie gewollt, als neue Basislinie übernehmen." if de
                     else "Check the change under Monitoring › Baselines; if it is intended, accept it as the new baseline.")
    if context.get(MUTE_ENDED_KEY):
        lines.append(body_line(MUTE_ENDED_KEY, context[MUTE_ENDED_KEY], language) or "")
    return subject, "\n".join([subject, "", *lines])


# ── Scheduled reports (1.47, A-8): a report that was not sent. Rendered from codes: the name of the schedule, the kind of report and why, never report content ─────

REPORT_TYPES = ("report_not_sent",)

_REPORT_KINDS = {
    "changes": ("Änderungsbericht", "Change report"), "security": ("Sicherheitsbericht", "Security report"),
    "recertification": ("Rezertifizierung der Regeln", "Rule recertification"), "baselines": ("Abweichung von der Basislinie", "Baseline deviation"),
}
_REPORT_REASONS = {
    "creator_gone": ("Das Konto, das den Bericht geplant hat, gibt es nicht mehr.", "The account that planned the report no longer exists."),
    "creator_no_permission": ("Das Konto, das den Bericht geplant hat, darf ihn nicht mehr lesen oder planen.", "The account that planned the report may no longer read or plan it."),
    "recipient_not_allowed": ("Ein Empfänger gehört nicht mehr zu den bekannten Empfängern, und das planende Konto darf keine anderen Adressen eintragen.",
                              "A recipient is no longer one of the known recipients, and the planning account may not enter other addresses."),
    "group_gone": ("Die Gerätegruppe des Berichts gibt es nicht mehr.", "The device group of the report no longer exists."),
    "feature_off": ("Die Funktion hinter dem Bericht ist ausgeschaltet.", "The function behind the report is switched off."),
    "smtp_not_configured": ("Der E-Mail-Versand ist nicht eingerichtet.", "E-mail sending is not set up."),
    "send_failed": ("Der Versand ist fehlgeschlagen.", "Sending failed."),
    "interrupted": ("Der Versand wurde unterbrochen (OPNexus war beendet oder wurde umgeschaltet).", "Sending was interrupted (OPNexus was stopped or switched over)."),
    "build_failed": ("Der Bericht konnte nicht erstellt werden.", "The report could not be built."),
}


def render_report_not_sent(problem, transition: str, language: str) -> tuple[str, str]:
    """(subject, body): the name of the schedule, the kind of report and the reason. No recipient, no content."""
    context = problem.context or {}
    de = language != "en"
    label = "Geplanter Bericht nicht versendet" if de else "Scheduled report not sent"
    subject = f"OPNexus: {label}"
    kind = _REPORT_KINDS.get(context.get("report_kind"), (str(context.get("report_kind")),) * 2)[0 if de else 1]
    reason = _REPORT_REASONS.get(context.get("reason"), _REPORT_REASONS["send_failed"])[0 if de else 1]
    lines = [f"{context.get('name') or '?'} ({kind})", reason]
    if context.get("at"):
        lines.append(("Geplant für: " if de else "Planned for: ") + _stamp(context["at"]))
    lines.append("Unter Monitoring › Berichte prüfen." if de else "Check it under Monitoring › Reports.")
    return subject, "\n".join([subject, "", *lines])
