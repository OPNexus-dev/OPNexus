// The pages of the settings (DESIGN-IA 1.48, section 4.5): the pure part. One page holds one form (or one small set that belongs together) and has its
// own address /settings/<slug>. The overview at /settings, the list beside each page, the browser title and the command palette all read this table.

export type SettingsGroup = "me" | "messages" | "work" | "server";

export interface SettingsPageInfo {
  slug: string;
  group: SettingsGroup;
  /** Words people search for that the name of the page does not say (German and English, both always searched). */
  keywords: readonly string[];
}

const p = (slug: string, group: SettingsGroup, ...keywords: string[]): SettingsPageInfo => ({ slug, group, keywords });

export const SETTINGS_PAGES: readonly SettingsPageInfo[] = [
  p("account", "me", "Passwort", "Password", "Konto", "Account", "2FA", "TOTP", "Zweiter Faktor", "Two-factor"),
  p("appearance", "me", "Darstellung", "Dark Mode", "Darkmode", "Light Mode", "Theme", "Farbschema", "Hell", "Dunkel", "Sprache", "Language"),
  p("notifications", "messages", "Webhook", "E-Mail", "Email", "SMTP", "ntfy", "Telegram", "Slack", "Teams", "Kanal", "Channel", "Heartbeat"),
  p("notification-events", "messages", "Ereignisse", "Events", "Alarm", "Abfrageintervall", "Poll interval"),
  p("notification-limits", "messages", "Grenzwerte", "Thresholds", "Schwellwert", "Dienste", "Services", "Watchlist", "Frist", "Grace period", "Kea HA", "Basislinie", "Baseline"),
  p("duties", "work", "Aufgabentrennung", "Separation of duties", "Kommentar", "Comment", "Operator"),
  p("approvals", "work", "Freigaben", "Vier-Augen", "Approval", "Four eyes"),
  p("rule-lifecycle", "work", "Lebenszyklus", "Lifecycle", "Rezertifizierung", "Recertification", "Bereinigung", "Cleanup"),
  p("features", "work", "Blueprints", "Funktionen", "Features"),
  p("guarded-change", "work", "Guarded Change", "Geschützte Änderung", "Verkehrstest", "Rückrollen", "Rollback"),
  p("sign-in", "server", "Sitzung", "Session", "Anmeldung", "Sign-in", "Brute force", "Rateversuche"),
  p("sso", "server", "SSO", "OIDC", "OpenID", "Single Sign-on"),
  p("address", "server", "Adresse", "Port", "Proxy", "Hostname", "Address"),
  p("web-certificate", "server", "Zertifikat", "Certificate", "TLS", "HTTPS"),
  p("gui-access", "server", "Weboberfläche", "Web interface", "GUI", "Fernzugriff"),
  p("operation", "server", "Betrieb", "Operation", "Überwachung", "Monitoring", "Intervall", "Aufbewahrung", "Retention"),
  p("logs", "server", "Logs", "Log-Erfassung", "Log intake", "Aufbewahrung", "Speicherplatz"),
  p("backups", "server", "Sicherung", "Backup", "Offsite", "S3"),
  p("git-export", "server", "Git", "Export", "Repository"),
  p("audit-export", "server", "Syslog", "Audit", "Export", "SIEM"),
  p("updates", "server", "Update", "Version", "OPNexus aktualisieren", "Upgrade"),
  p("ha", "server", "HA", "Hochverfügbarkeit", "High availability", "Standby", "Replica", "VIP"),
];

export const SETTINGS_GROUPS: readonly SettingsGroup[] = ["me", "messages", "work", "server"];

// The pages about data (backups, exports) are listed for whoever holds one of these.
const DATA_PERMISSIONS = ["settings.view", "backups.settings", "audit.export"];
const DATA_PAGES = ["backups", "git-export", "audit-export"];

/** The pages an account is offered. Every other page says by itself what is locked. `held`: what the account holds, as far as the server said. */
export function visibleSettingsPages(held: { loaded: boolean; known: boolean; permissions: ReadonlySet<string> }): SettingsPageInfo[] {
  return SETTINGS_PAGES.filter((page) => {
    if (DATA_PAGES.includes(page.slug) && held.loaded && !DATA_PERMISSIONS.some((name) => held.permissions.has(name))) return false;
    if (page.slug === "approvals" && held.loaded && held.known && !held.permissions.has("approvals.read")) return false;
    return true;
  });
}

export const settingsHref = (slug: string) => `/settings/${slug}`;

export function settingsPage(slug: string | null | undefined): SettingsPageInfo | null {
  return SETTINGS_PAGES.find((page) => page.slug === slug) ?? null;
}

export const settingsLabelKey = (slug: string) => `settings.page.${slug}`;
export const settingsHintKey = (slug: string) => `settings.pageHint.${slug}`;

/** i18n key of the name of the settings page at `pathname`, or null. */
export function settingsTitleKey(pathname: string | null | undefined): string | null {
  const found = SETTINGS_PAGES.find((page) => settingsHref(page.slug) === pathname);
  return found ? settingsLabelKey(found.slug) : null;
}
