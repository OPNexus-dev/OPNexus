"use client";

import { Logo } from "@/components/Logo";
import { api } from "@/lib/api";
import { docsPathFor, docsUrl } from "@/lib/docs";
import clsx from "clsx";
import {
  BookOpen,
  Cable,
  FolderTree,
  Globe,
  GitBranch,
  HardDrive,
  Activity,
  Clock,
  Camera,
  LayoutGrid,
  Sliders,
  GitCompare,
  Boxes,
  KeyRound,
  LayoutDashboard,
  Link2,
  Layers,
  ListChecks,
  LogOut,
  Network,
  RefreshCw,
  Route,
  Router,
  ScanSearch,
  ScrollText,
  Search,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Tags,
  Ban,
  Tag,
  Users,
  Waypoints,
  Waves,
  FileCode2,
  History,
  ArrowLeftRight,
  ClipboardCheck,
  Copy,
  Puzzle,
  FileCheck,
  CalendarClock,
  UserCog,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useCallback, useEffect, useId, useMemo, useState } from "react";
import { forgetPermissions, usePermissions } from "@/lib/usePermissions";
import { useApprovalNav } from "@/lib/approvalNav";
import { useBlueprintNav } from "@/lib/blueprintNav";
import { useGuardedChangeNav } from "@/lib/guardedChangeNav";
import { Lock, Menu } from "lucide-react";
import { NavDrawer } from "@/components/NavDrawer";
import { IconButton } from "@/components/ui/IconButton";
import { badgeToneClasses } from "@/components/ui/Badge";
import { ScrollRow } from "@/components/ui/ScrollRow";
import { useBreakpoint } from "@/lib/useBreakpoint";
import { navPermission } from "@/lib/navPermission";
import { OPEN_COMMAND_PALETTE_EVENT } from "@/lib/events";
import { useLanguage } from "@/components/LanguageProvider";
import { PresentationToggle } from "@/components/Presentation";

export type NavItem = {
  href: string; label: string; icon: typeof Network; keywords?: string[];
  /** Reachable by search and as a link on its area's pages, but not listed in the menus (docs/DESIGN-UI-2026-11.md E5). */
  hideInNav?: boolean;
  /** Addresses outside `href` that belong to this entry (the other pages of its area): the entry is the current one there too. */
  owns?: string[];
  /** The name in the menus when it differs from the name of the page behind `href` ("Routing" leads to "Gateways"). */
  labelKey?: string;
};
export type NavGroup = { key: string; label: string; icon: typeof Network; items: NavItem[] };

// keywords catch searches that use a different word than the page's own
// label/heading (e.g. "darkmode" for the theme radio group under
// Einstellungen → Darstellung, which never spells out that word itself) —
// each list is grounded in what the target page actually shows, not
// invented, so a hit always lands somewhere the term is genuinely relevant.
export const navGroups: NavGroup[] = [
  {
    key: "overview",
    label: "Flotte",
    icon: Network,
    items: [
      { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard, keywords: ["Startseite", "Home", "Offene Aktionen", "Sicherheitswarnungen", "Fleet-Status"] },
      { href: "/hosts", label: "Firewalls", icon: Network, keywords: ["Firewalls", "Hosts", "OPNsense-Instanzen"] },
      { href: "/cluster", label: "Cluster", icon: Layers, keywords: ["CARP", "Hochverfügbarkeit", "Failover", "HA", "Master", "Backup"] },
      {
        href: "/updates",
        label: "Updates", owns: ["/rollouts"],
        icon: RefreshCw,
        keywords: ["Firmware", "OPNsense-Updates", "Pakete", "Wartung", "Neustart erforderlich", "Versionen"],
      },
      {
        href: "/rollouts",
        label: "Rollouts", hideInNav: true,
        icon: Waves,
        keywords: ["Update-Ringe", "Canary", "Wellen", "Rollout", "Wartungsfenster", "Firmware-Rollout", "Pilot", "Health-Gate", "Ringe"],
      },
    ],
  },
  {
    key: "policy",
    label: "Regelwerk",
    icon: Shield,
    items: [
      { href: "/rules", label: "Regeln", icon: Shield, keywords: ["Firewall-Regeln", "Filter"] },
      { href: "/nat", label: "NAT", icon: ArrowLeftRight, keywords: ["Port Forward", "Portweiterleitung", "1:1 NAT", "Outbound NAT", "NPTv6", "NPT", "IPv6 prefix translation", "Prefix-Übersetzung", "Masquerade"] },
      { href: "/aliases", label: "Aliase", icon: Tags, keywords: ["Netzwerk-Objekte", "Netzwerkgruppen"] },
      { href: "/groups", label: "Gruppen", owns: ["/policy-hierarchy", "/categories"], icon: FolderTree, keywords: ["Gerätegruppen", "Device Groups"] },
      { href: "/policy-hierarchy", label: "Policy-Hierarchie", hideInNav: true, icon: GitBranch, keywords: ["Pre-Rules", "Post-Rules", "Vererbung", "Inheritance", "Hierarchische Policies"] },
      { href: "/categories", label: "Kategorien", hideInNav: true, icon: Tag, keywords: ["Categories", "Kategorie", "Regel-Kategorien", "Labels", "Etiketten", "Farbe"] },
      { href: "/blocklist", label: "Sperrliste", icon: Ban, keywords: ["Sperren", "IP sperren", "Adresse sperren", "Block list", "Block IP", "Angreifer", "Notfall"] },
      { href: "/ids", label: "IDS/IPS", icon: ScanSearch, keywords: ["IDS", "IPS", "Suricata", "Einbruchserkennung", "Einbruchsschutz", "Intrusion detection", "Intrusion prevention", "Profil", "Profile", "Regelsätze", "Rule sets", "Signatur", "Signature"] },
      { href: "/analysis", label: "Analyse", icon: ScanSearch, keywords: ["Welche Regel", "Welche Regel trifft", "Pfad", "Simulation", "Firewall-Regel prüfen", "Paket-Test", "Rule match", "Which rule", "Rule analysis", "Packet path", "Trace", "Bereinigung", "ungenutzte Regeln", "verdeckte Regeln", "doppelte Regeln", "Shadow", "Regelverlauf", "Cleanup", "Unused rules", "Shadowed rules", "Duplicate rules", "Rule history"] },
    ],
  },
  {
    key: "network",
    label: "Netzwerk",
    icon: Cable,
    items: [
      { href: "/network/interfaces", label: "Schnittstellen", owns: ["/network/vlans", "/network/devices"], icon: Cable, keywords: ["Interfaces", "IP-Adressen", "WAN", "LAN", "Zuweisung"] },
      { href: "/network/vlans", label: "VLANs", hideInNav: true, icon: Layers, keywords: ["VLAN-Tag", "802.1q"] },
      { href: "/network/devices", label: "Geräte", hideInNav: true, icon: Boxes, keywords: ["LAGG", "Link Aggregation", "Bridge", "Brücke", "Loopback", "GRE", "Tunnel"] },
      { href: "/network/vips", label: "Virtuelle IPs", icon: Tags, keywords: ["CARP-VIP", "IP-Alias", "VHID"] },
      { href: "/network/gateways", label: "Routing", owns: ["/network/routes"], labelKey: "nav.items.routing", icon: Router, keywords: ["Standard-Gateway", "Uplink"] },
      { href: "/network/routes", label: "Routen", hideInNav: true, icon: Route, keywords: ["Routing", "Statische Routen"] },
      { href: "/network/dns", label: "DNS", icon: Globe, keywords: ["Unbound", "Host-Override", "Hostnamen"] },
      { href: "/network/dns/forwards", label: "DNS › Weiterleitungen", icon: Globe, hideInNav: true, keywords: ["Weiterleitung", "Weiterleitungen", "Forwarding", "Forwarder", "DNS over TLS", "DoT", "Domain-Weiterleitung", "Domain override"] },
      { href: "/network/dns/access", label: "DNS › Zugriff und Blocklisten", icon: Globe, hideInNav: true, keywords: ["Zugriffsliste", "Access list", "ACL", "Blockliste", "Blocklist", "DNSBL", "Werbeblocker", "Ad blocking"] },
      { href: "/network/dns/settings", label: "DNS › Einstellungen", icon: Globe, hideInNav: true, keywords: ["DNSSEC", "DNS64", "Rebind-Schutz", "Rebind protection", "dnsmasq", "Wer nutzt diese Firewall als DNS", "Who uses this firewall as DNS", "Kernauslastung"] },
      { href: "/network/dns/diagnostics", label: "DNS › Diagnose", icon: Globe, hideInNav: true, keywords: ["Diagnose", "Diagnostics", "Namenstest", "Name test", "Weiterleitungstest", "Statistik", "Cache", "Upstream", "Wirksame Namen", "Auslastungsverlauf"] },
      { href: "/network/dns/fleet", label: "DNS › Alle Firewalls", icon: Globe, hideInNav: true, keywords: ["Alle Firewalls", "All firewalls", "Flotte", "Fleet", "Konsistenz", "Consistency", "Einträge aller Firewalls"] },
      { href: "/network/dhcp", label: "DHCP", icon: Server, keywords: ["Kea", "dnsmasq", "Prüfungen", "Checks", "Lease", "Leases", "Auslastung", "Pool usage", "Umzug von ISC", "Migration"] },
      { href: "/network/dhcp/assignments", label: "DHCP › Zuweisungen", icon: Server, hideInNav: true, keywords: ["Reservierung", "Reservation", "Statische Zuweisung", "Static mapping", "Subnetz", "Bereich", "Range", "Zuweisungen", "CSV", "ISC"] },
      { href: "/network/dhcp/service", label: "DHCP › Dienst", icon: Server, hideInNav: true, keywords: ["Relay", "DHCP-Relay", "Optionen", "Options", "PXE", "Netzwerk-Boot", "TFTP", "Control Agent", "DDNS", "Router Advertisement", "Lease-Zeit"] },
      { href: "/network/dhcp/ha", label: "DHCP › Hochverfügbarkeit", icon: Server, hideInNav: true, keywords: ["Hochverfügbarkeit", "High availability", "HA", "Kea-HA", "Failover", "Peer", "Partner", "Split-Brain"] },
      { href: "/addresses", label: "Adressen", icon: Network, keywords: ["IP-Adresse", "MAC-Adresse", "Wer hat die Adresse", "IPAM", "Adressübersicht", "Address overview", "Free address", "Freie Adresse", "Konflikt", "Lease suchen"] },
      { href: "/network/compare", label: "Abgleich", icon: GitCompare, keywords: ["Vergleich", "Cluster", "HA", "Abweichung", "Drift", "Unterschiede"] },
    ],
  },
  {
    key: "vpn",
    label: "VPN",
    icon: KeyRound,
    items: [
      { href: "/vpn/overview", label: "Übersicht", icon: Network, keywords: ["VPN-Übersicht", "Karte", "Topologie", "Diagramm", "Gegenstelle", "Tunnelübersicht", "Sternnetz", "VPN overview", "Map", "Topology", "Diagram", "Counterpart", "Remote site", "Management-Tunnel"] },
      { href: "/ipsec", label: "IPsec", icon: KeyRound, keywords: ["Site-to-Site", "PSK", "Pre-Shared Key", "Tunnel"] },
      { href: "/openvpn", label: "OpenVPN", icon: Cable, keywords: ["Server", "Client", "TLS-Auth", "TLS-Crypt"] },
      { href: "/wireguard", label: "WireGuard", icon: Waypoints, keywords: ["Peer", "Tunnel", "Endpoint"] },
      { href: "/certificates", label: "Zertifikate", icon: ShieldCheck, keywords: ["TLS", "SSL", "Let's Encrypt", "ACME", "Trust-Store", "CA"] },
    ],
  },
  {
    key: "hostsystem",
    label: "Firewall-System",
    icon: HardDrive,
    items: [
      { href: "/hostsystem/fleet", label: "Grundeinstellungen", owns: ["/hostsystem/tunables", "/hostsystem/cron", "/hostsystem/syslog", "/hostsystem/rollouts"], icon: LayoutGrid, keywords: ["Flottenmatrix", "Fleet settings", "Einstellungen vergleichen", "Abweichung", "Zeitzone", "NTP", "Hostname", "Benutzer", "Gruppen", "Kategorien", "Matrix"] },
      { href: "/hostsystem/tunables", label: "Tunables", hideInNav: true, icon: Sliders, keywords: ["sysctl", "Kernel", "kTLS", "Systemparameter"] },
      { href: "/hostsystem/cron", label: "Cron", hideInNav: true, icon: Clock, keywords: ["Zeitplan", "Aufgaben", "Jobs", "geplante Aufgaben"] },
      { href: "/hostsystem/syslog", label: "Syslog", hideInNav: true, icon: ScrollText, keywords: ["Remote-Logging", "Log-Ziel", "Logserver"] },
      { href: "/accounts", label: "Konten", icon: UserCog, keywords: ["Benutzer", "Gruppen", "Rechte", "API-Schlüssel", "SSH", "SSH-Schlüssel", "2FA", "OTP", "Zweiter Faktor", "root-Passwort", "Offboarding", "Firewall accounts", "Users", "Groups", "Privileges", "API keys", "Second factor", "Passwort", "Konto", "Abgleich", "Übernehmen"] },
      { href: "/plugins", label: "Plugins", icon: Puzzle, keywords: ["Plugin", "Plugins", "Pakete", "Packages", "Plugin-Inventar", "Plugin inventory", "Installieren", "Install", "Sperren", "Lock", "HA-Vergleich", "Partner"] },
      { href: "/hostsystem/snapshots", label: "Snapshots", icon: Camera, keywords: ["ZFS", "Boot-Umgebung", "Sicherung vor Änderung"] },
      { href: "/hostsystem/diagnostics", label: "Diagnose", icon: Activity, keywords: ["Ping", "Traceroute", "Port prüfen", "Portprobe", "DNS-Abfrage", "Erreichbarkeit", "Fehlersuche"] },
    ],
  },
  {
    key: "monitoring",
    label: "Überwachung",
    icon: ScrollText,
    items: [
      { href: "/logs", label: "Logs", icon: ScrollText, keywords: ["Firewall-Logs", "Geblockt", "Blocked", "Top Ports"] },
      { href: "/security", label: "Sicherheitslage", icon: ShieldAlert, keywords: ["Compliance", "Härtung", "Score", "Regel-Hygiene", "Any-Any", "SSH", "Sicherheit", "Prüfung"] },
      { href: "/baselines", label: "Basislinien", icon: FileCheck, keywords: ["Baseline", "Baselines", "Abweichung", "Drift", "Soll-Stand", "Sollzustand", "Konfiguration vergleichen", "Configuration drift", "Deviation", "Reference state", "Nachtlauf"] },
      { href: "/reports", label: "Berichte", icon: CalendarClock, keywords: ["Bericht", "Berichte", "Report", "Reports", "Zeitplan", "Schedule", "Scheduled report", "E-Mail-Bericht", "Versand", "PDF", "Drucken", "Print", "CSV", "Rezertifizierung", "Recertification", "Compliance-Bericht"] },
      { href: "/reports/recertification", label: "Berichte › Rezertifizierung", icon: CalendarClock, hideInNav: true, keywords: ["Rezertifizierung", "Recertification", "Regelprüfung", "Rule review", "Überfällig", "Overdue", "Druckansicht", "Print view", "PDF"] },
      { href: "/reports/baselines", label: "Berichte › Abweichung von der Basislinie", icon: CalendarClock, hideInNav: true, keywords: ["Basislinie", "Baseline", "Abweichung", "Deviation", "Druckansicht", "Print view", "PDF"] },
      { href: "/audit", label: "Audit", icon: History, keywords: ["Deploy-Historie", "Protokoll", "Verlauf", "Änderungsbericht", "Change report", "Stichtag"] },
    ],
  },
  {
    key: "system",
    label: "Verwaltung",
    icon: Settings,
    items: [
      {
        href: "/settings",
        label: "Einstellungen",
        icon: Settings,
        keywords: [
          "Darstellung",
          "Dark Mode",
          "Darkmode",
          "Light Mode",
          "Theme",
          "Farbschema",
          "Hell",
          "Dunkel",
          "Passwort ändern",
          "Password",
          "Konto",
          "Benachrichtigungen",
          "Webhook",
          "E-Mail",
          "SMTP",
        ],
      },
      {
        href: "/users",
        label: "Benutzer & Rollen",
        icon: Users,
        keywords: ["User", "Accounts", "Rollen", "Rechte", "Read-Only", "Nur-Lesen", "Admin-Rolle", "Passwort zurücksetzen"],
      },
      {
        href: "/tokens",
        label: "API-Tokens",
        icon: KeyRound,
        keywords: ["API", "Token", "Bearer", "Prometheus", "Metriken", "Automatisierung", "CI", "Skript", "MCP", "Schlüssel"],
      },
      {
        href: "/overlay",
        label: "Management-Tunnel",
        icon: Link2,
        keywords: ["Overlay", "WireGuard", "NAT", "CGNAT", "Hub", "hinter NAT", "Fernzugriff", "Außenstelle", "Filiale", "ohne öffentliche IP"],
      },
      {
        href: "/config",
        label: "Konfiguration als Code",
        icon: FileCode2,
        keywords: ["YAML", "GitOps", "Git", "Export", "Import", "IaC", "Infrastructure as Code", "CI", "Sicherung", "Wiederherstellung", "Configuration as code", "apply", "dry-run", "Prune"],
      },
      {
        href: "/setup",
        label: "Einrichtung",
        icon: ListChecks,
        hideInNav: true,
        keywords: ["Assistent", "Wizard", "Setup", "Erste Schritte", "Onboarding", "Firewall verbinden", "API-Key", "Einführung"],
      },
    ],
  },
];

/**
 * The page of the four-eyes approvals (R18). It is NOT part of `navGroups`: it only appears (as the last page of the fleet group) while the duty is
 * on or requests are open, so with the duty off the menus, the sub navigation and the command palette are exactly what they were before.
 */
export const approvalsNavItem: NavItem = {
  href: "/approvals",
  label: "Freigaben",
  icon: ClipboardCheck,
  keywords: ["Antrag", "Anträge", "Vier-Augen", "Freigabe", "Approval", "Approvals", "Four eyes", "Request approval"],
};

/**
 * The page of the blueprints (R20): a new firewall from a blueprint. Like the approvals it is NOT part of `navGroups`: it is appended to the fleet
 * group only while the switch "Blueprints" (Settings) is on and the account may read the policies. With the switch off the menus, the sub navigation
 * and the command palette are exactly what they were before.
 */
/**
 * Guarded Change (beta). Like the blueprints it is NOT part of `navGroups`: it is appended to the policy group only while the switch
 * "Guarded Change" (Settings, default off) is on and the account may read the policies. Off = the menus are what they were before.
 */
export const guardedChangeNavItem: NavItem = { href: "/guarded-change", label: "Guarded Change (Beta)", icon: ShieldCheck, keywords: ["Geschützte Änderung", "Verkehrstest", "Rückrollen", "Guarded change", "Traffic test", "Rollback"] };

export const blueprintsNavItem: NavItem = {
  href: "/blueprints",
  label: "Blueprints",
  icon: Copy,
  keywords: ["Firewall einrichten", "Neue Firewall", "Filiale", "Vorlage", "Blueprint", "Set up a firewall", "New firewall", "Template", "Branch", "Einrichtungsassistent"],
};

/** The number on a menu entry (waiting approvals); nothing at all for zero. Read aloud as part of the link's name. */
export function NavCount({ count, className }: { count: number; className?: string }) {
  if (count <= 0) return null;
  return <span data-testid="approvals-count" className={clsx("inline-flex min-w-5 items-center justify-center rounded-full border px-1.5 text-xs font-semibold tabular-nums", badgeToneClasses.warning, className)}>{count > 99 ? "99+" : count}</span>;
}

/** i18n key for a nav item: "/network/vlans" -> nav.items.network-vlans (a slash would read as a nested path). */
export function navLabelKey(href: string): string {
  return `nav.items.${href.slice(1).replace(/\//g, "-")}`;
}

/** The name of an entry in the menus and the command palette. */
export function navItemLabelKey(item: Pick<NavItem, "href" | "labelKey">): string {
  return item.labelKey ?? navLabelKey(item.href);
}

/** True when pathname belongs to the entry: its page, something below it, or another page of its area. */
export function isActiveNav(pathname: string | null | undefined, item: Pick<NavItem, "href" | "owns">): boolean {
  return matchesNav(pathname, item.href) || !!item.owns?.some((href) => matchesNav(pathname, href));
}

/** True when pathname is the nav item's page or below it ("/hostsystem/x" must NOT match "/hosts"). */
export function matchesNav(pathname: string | null | undefined, href: string): boolean {
  return !!pathname && (pathname === href || pathname.startsWith(href + "/"));
}

export function Nav() {
  const { t, language } = useLanguage();
  const pathname = usePathname();
  const router = useRouter();
  const breakpoint = useBreakpoint();
  const compact = breakpoint !== "desktop";
  const [readOnly, setReadOnly] = useState(false);
  const [username, setUsername] = useState<string | undefined>();
  const [customRole, setCustomRole] = useState<string | null>(null);   // the name of a custom role (a built-in role has no extra name)
  const [menuOpen, setMenuOpen] = useState(false);
  const menuId = useId();

  const groups = useVisibleNavGroups();
  const approvals = useApprovalNav();
  const activeGroup = groups.find((g) => g.items.some((i) => isActiveNav(pathname, i))) ?? null;
  const subItems = activeGroup ? activeGroup.items.filter((i) => !i.hideInNav) : [];
  const closeMenu = useCallback(() => setMenuOpen(false), []);

  useEffect(() => {
    api.me().then((state) => { setReadOnly(state.read_only ?? state.role === "read_only"); setUsername(state.username); setCustomRole(state.role && !["admin", "operator", "read_only"].includes(state.role) ? (state.role_name ?? state.role) : null); }).catch(() => {});
  }, []);

  // The menu closes on every navigation and when the screen grows into the desktop layout.
  useEffect(() => { setMenuOpen(false); }, [pathname, compact]);

  async function handleLogout() {
    await api.logout();
    forgetPermissions();   // the next account to sign in on this page must not inherit what this one was allowed to see
    router.push("/login");
  }

  const roleLabel = customRole ? t("nav.readOnlyCustom", { role: customRole }) : t("nav.readOnly");

  return (
    <header className="border-b border-slate-200 bg-white print:hidden">
      <div className="mx-auto flex max-w-[120rem] items-center gap-x-3 px-3 py-2.5 sm:px-6 lg:max-xl:gap-x-2">
        {compact && (
          <IconButton
            icon={Menu}
            label={t("nav.openMenu")}
            onClick={() => setMenuOpen(true)}
            aria-expanded={menuOpen}
            aria-controls={menuId}
            aria-haspopup="dialog"
            className="-ml-2"
          />
        )}
        <Link href="/about" title={t("nav.aboutTitle")} className="touch-link shrink-0">
          <Logo className="h-6 w-auto sm:h-7" />
        </Link>
        {!compact && (
          <nav aria-label={t("nav.mainNavigation")} className="flex shrink-0 gap-0.5 lg:max-xl:gap-0">
            {groups.map(({ key, icon: Icon, items }) => {
              const active = activeGroup?.key === key;
              const first = items.find((i) => !i.hideInNav) ?? items[0];
              return (
                <Link
                  key={key}
                  href={first.href}
                  aria-current={active ? "true" : undefined}
                  className={clsx(
                    "flex shrink-0 items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-sm font-medium transition-colors lg:max-xl:px-2",
                    active ? "bg-brand-50 text-brand-600" : "text-slate-600 hover:bg-slate-100"
                  )}
                >
                  <Icon size={16} aria-hidden="true" className={clsx("hidden", readOnly ? "min-[1440px]:block" : "min-[1280px]:block")} />
                  {t(`nav.groups.${key}`)}
                  {key === "overview" && approvals.count > 0 && <span aria-hidden="true" data-testid="approvals-dot" className="h-2 w-2 rounded-full bg-[rgb(var(--tone-warning-text))]" />}
                </Link>
              );
            })}
          </nav>
        )}
        {/* The badge gives way, never the menu: it is cut with an ellipsis, and where the seven groups fill the row
            (1024 to 1279 px) only the lock is left, with the words for screen readers and as the tooltip. */}
        {readOnly && (
          <span
            title={`${roleLabel}. ${t("nav.readOnlyDescription")}`}
            className="ml-auto flex min-w-0 items-center rounded-full bg-flame-50 px-2.5 py-1 text-xs font-medium text-flame-800 lg:max-xl:shrink-0 lg:max-xl:px-1.5"
          >
            <Lock size={14} aria-hidden="true" className="hidden lg:max-xl:block" />
            <span className="truncate lg:max-xl:sr-only">{roleLabel}</span>
          </span>
        )}
        <button
          onClick={() => window.dispatchEvent(new Event(OPEN_COMMAND_PALETTE_EVENT))}
          title={t("nav.search")}
          className={clsx(
            "flex shrink-0 items-center gap-2 rounded-lg border border-slate-200 px-2.5 py-1.5 text-sm text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-700 sm:px-3 [@media(pointer:coarse)]:min-h-11",
            !readOnly && "ml-auto"
          )}
        >
          <Search size={16} aria-hidden="true" />
          {/* The name comes from the content, so it always holds the visible text (WCAG 2.5.3 label in name): "Search" + the shortcut where it is shown. */}
          <span className="sr-only">{t("nav.searchName")}</span>
          <span className="hidden text-xs text-slate-400 sm:inline">⌘K</span>
        </button>
        {!compact && <PresentationToggle />}
        <a
          href={docsUrl(language, docsPathFor(pathname))}
          target="_blank"
          rel="noopener noreferrer"
          title={t("nav.docs")}
          aria-label={t("nav.docs")}
          className="flex shrink-0 items-center rounded-lg px-2.5 py-1.5 text-sm font-medium text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-700 [@media(pointer:coarse)]:min-h-11"
        >
          <BookOpen size={16} aria-hidden="true" />
        </a>
        <button
          onClick={handleLogout}
          title={t("nav.logout")}
          aria-label={t("nav.logout")}
          className="flex shrink-0 items-center rounded-lg px-2.5 py-1.5 text-sm font-medium text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-700 [@media(pointer:coarse)]:min-h-11"
        >
          <LogOut size={16} aria-hidden="true" />
        </button>
      </div>
      {activeGroup && subItems.length > 1 && (
        <div className="border-t border-slate-100 bg-slate-50">
          <div className="mx-auto flex max-w-[120rem] items-center px-3 py-1.5 sm:px-6">
            {/* The group name stays put; only the pages of the group scroll. */}
            {compact && (
              <span className="shrink-0 pr-3 text-xs font-semibold uppercase tracking-wide text-slate-400">{t(`nav.groups.${activeGroup.key}`)}</span>
            )}
            <div className="min-w-0 flex-1">
              <ScrollRow activeKey={pathname ?? ""} className="gap-0.5 sm:gap-1">
                <nav aria-label={t("nav.subNavigation")} className="flex items-center gap-0.5 sm:gap-1">
                  {subItems.map((item) => {
                    const { href, icon: Icon } = item;
                    const active = isActiveNav(pathname, item);
                    return (
                      <Link
                        key={href}
                        href={href}
                        aria-current={active ? "page" : undefined}
                        className={clsx(
                          "flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md px-2.5 py-1 text-sm transition-colors [@media(pointer:coarse)]:min-h-11",
                          active ? "bg-white font-medium text-brand-600 shadow-sm" : "text-slate-500 hover:bg-white hover:text-slate-700"
                        )}
                      >
                        <Icon size={14} aria-hidden="true" />
                        {t(navItemLabelKey(item))}
                        {href === approvalsNavItem.href && <NavCount count={approvals.count} />}
                      </Link>
                    );
                  })}
                </nav>
              </ScrollRow>
            </div>
          </div>
        </div>
      )}
      {compact && (
        <NavDrawer
          id={menuId}
          open={menuOpen}
          onClose={closeMenu}
          pathname={pathname}
          username={username}
          roleLabel={readOnly ? roleLabel : undefined}
          onLogout={handleLogout}
        />
      )}
    </header>
  );
}


export { navPermission };

/** The menu groups with the pages this account may look at; before the answer is known (or from a server that does not say), all. */
export function useVisibleNavGroups(): NavGroup[] {
  const held = usePermissions();
  const approvals = useApprovalNav();
  const blueprints = useBlueprintNav();
  const guarded_change = useGuardedChangeNav();
  return useMemo(() => {
    // With the approval duty off (and nothing open) and both switches off the list is navGroups, entry for entry.
    const append = (list: NavGroup[], key: string, item: NavItem) => list.map((g) => (g.key === key ? { ...g, items: [...g.items, item] } : g));
    let base = navGroups;
    if (blueprints.visible) base = append(base, "overview", blueprintsNavItem);
    if (approvals.visible) base = append(base, "overview", approvalsNavItem);
    if (guarded_change.visible) base = append(base, "policy", guardedChangeNavItem);
    if (!held.loaded || !held.known) return base;
    return base
      .map((g) => ({ ...g, items: g.items.filter((i) => { const need = navPermission(i.href); return !need || held.permissions.has(need); }) }))
      .filter((g) => g.items.some((i) => !i.hideInNav));
  }, [held, approvals.visible, blueprints.visible, guarded_change.visible]);
}
