// Types and small helpers of the ISC move report (1.44 Phase 2, P2-13, stage 1). The report is computed by the server (read only); this file only
// describes it and sorts it for the page. The items of static assignments carry MAC addresses and names (personal data): the server sends them
// only to a caller with `hosts.leases`, and the page keeps them in component state only.
import type { BadgeTone } from "@/components/ui/Badge";
import type { BatchItem } from "@/lib/networkBatch";

export type MigrationVerdict = "direct" | "adapted" | "manual" | "conflict" | "not_needed";
export const MIGRATION_VERDICTS: MigrationVerdict[] = ["direct", "adapted", "manual", "conflict", "not_needed"];
export type MigrationTargetService = "kea" | "dnsmasq";

export interface MigrationTargetObject { ref: string; kind: string; fields: Record<string, string>; refs: Record<string, string[]> }
export interface MigrationSubject { mac: string; client_id: string; address: string; hostname: string }
export interface MigrationItem {
  id: string;
  interface: string;
  category: string;
  source: string;
  verdict: MigrationVerdict;
  reason: string;
  hints: string[];
  params: Record<string, string | number | boolean | string[]>;
  targets: MigrationTargetObject[];
  depends_on: string[];
  subject: MigrationSubject | null;
}
export interface MigrationStaticStats { total: number; in_pool: number; without_ip: number; with_own_options: number; with_client_id: number; mac_on_other_interface: number }
/** A virtual IP of the firewall inside the network of an interface: a choice for the DNS server or router of the subnet (1.45 H5 a). */
export interface MigrationVip { address: string; mode: string; vhid: string }
/** Why an interface has no DHCP after the move (1.45 H5 b); "" = it keeps its DHCP. */
export type NoDhcpReason = "" | "interface_disabled" | "interface_off" | "interface_down";
export interface MigrationInterface {
  key: string;
  label: string;
  enabled: boolean;
  network: string;
  /** The interface's own static IPv4 address ("" = none). */
  address: string;
  vips: MigrationVip[];
  no_dhcp: NoDhcpReason;
  items: MigrationItem[];
  counts: Record<string, number>;
  staticmaps: MigrationStaticStats;
}
/** One special case that needs a person (1.45 H5 d): the name is the host name of the configuration (never a MAC address), else "<source> #<n>". */
export interface MigrationTodo { interface: string; category: "staticmap" | "option"; reason: string; name: string; named: boolean; item_id: string }
export interface MigrationStats {
  interfaces: number; interfaces_no_dhcp: number; enabled_interfaces: number; interfaces_without_ipv4: number; ranges: number; pools: number; staticmaps: number; staticmaps_skipped: number;
  staticmaps_in_pool: number; staticmaps_without_ip: number; staticmaps_with_own_options: number; staticmaps_with_client_id: number;
  macs_on_several_interfaces: number; failover_interfaces: number; ddns_interfaces: number;
}
export interface MigrationReport {
  target: MigrationTargetService;
  interfaces: MigrationInterface[];
  summary: Record<string, number>;
  categories: Record<string, Record<string, number>>;
  reasons: Record<string, number>;
  stats: MigrationStats;
  todo: MigrationTodo[];
  todo_total: number;
  notes: string[];
  details_hidden: boolean;
  // True when the proposed target objects (they hold option values) were left out: the caller may not prepare changes (`hosts.prepare`).
  values_hidden: boolean;
  /** Of what this caller sees of the report: the plan asks for it, because the ids of the items count the assignments of the file. */
  fingerprint?: string;
}
export interface MigrationAnswer {
  host_id: string;
  target: MigrationTargetService;
  isc_status: "none" | "ok" | "throttled" | "unavailable";
  report: MigrationReport | null;
}

export const VERDICT_TONE: Record<MigrationVerdict, BadgeTone> = { direct: "success", adapted: "info", manual: "warning", conflict: "danger", not_needed: "neutral" };

/** What needs a person: everything that does not move by itself or collides with something. A switched-off, not-needed item is only listed on request. */
export function needsAttention(item: MigrationItem): boolean {
  return item.verdict === "adapted" || item.verdict === "manual" || item.verdict === "conflict";
}

/** The interfaces that have ISC data and will have NO DHCP after the move (1.45 H5 b): shown as a warning, never hidden by the filter. */
export function noDhcpInterfaces(report: MigrationReport): MigrationInterface[] {
  return report.interfaces.filter((i) => i.no_dhcp !== "");
}

/** The items of an interface for the table: all, or only those that need attention; the order of the server (network, range, pools, options, behaviour, assignments). */
export function visibleItems(iface: MigrationInterface, onlyAttention: boolean): MigrationItem[] {
  return onlyAttention ? iface.items.filter(needsAttention) : iface.items;
}

/** The reasons of the whole report, the most frequent first (then by code, so the order is stable). */
export function sortedReasons(report: MigrationReport): [string, number][] {
  return Object.entries(report.reasons).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
}

/** A short line that names one static assignment for a caller who may see it ("MAC  address  name"); "" when the report came without the details. */
export function subjectText(item: MigrationItem): string {
  const s = item.subject;
  if (!s) return "";
  return [s.mac || s.client_id, s.address, s.hostname].filter(Boolean).join("  ");
}

/** The share of the elements that need nothing from a person (direct or not needed), 0 to 100; 100 for an empty report. */
export function percentSettled(report: MigrationReport): number {
  const total = MIGRATION_VERDICTS.reduce((n, v) => n + (report.summary[v] ?? 0), 0);
  if (total === 0) return 100;
  return Math.round(((report.summary.direct ?? 0) + (report.summary.not_needed ?? 0)) * 100 / total);
}

/** A note code that is a warning (shown in a stronger tone) and not just information. */
export function isWarningNote(code: string): boolean {
  return code === "conflicts_not_checked" || code === "assignments_truncated" || code === "source_truncated" || code === "isc_other_interfaces" || code === "no_dhcp_after";
}

/**
 * The steps of the switch-over checklist as i18n keys (`dhcp.migration.checklist.<key>`), by what the firewall is: one of an HA pair or a single
 * firewall, and by the target. Only Kea has a high availability to set up and to check; dnsmasq does not synchronise leases, so a pair gets two
 * independent servers and no promise of an HA check.
 */
export function checklistKeys(pair: boolean, target: MigrationTargetService): string[] {
  return [
    pair ? "backup_pair" : "backup_single",
    pair ? (target === "kea" ? "create_pair_kea" : "create_pair_dnsmasq") : (target === "kea" ? "create_single_kea" : "create_single"),
    // Kea: the switch-on is its own text (the settings are saved first: saving fills in the values of the subnets that collect their options by themselves)
    "lease_time", "isc_off", target === "kea" ? "service_on_kea" : "service_on",
    pair ? (target === "kea" ? "check_pair_kea" : "check_pair_dnsmasq") : "check_single",
    "way_back", "remove_isc",
  ];
}

// ── Stage 2 (P2-20): the report as a batch change ─────────────────────────────────────────────────────────────────────────────────
// The server plans ONE interface at a time (`POST /hosts/{id}/dhcp/migration/batch?target=kea`, it only reads); the rows go to the batch dialog of P2-06 with
// `source: "migration"`. The rows hold option values and, for an account with `hosts.leases`, MAC addresses and names: they live in component state only.

export interface MigrationBlock { code: string; params: Record<string, string | number | boolean | string[]> }
export interface MigrationBatchRow { index: number; kind: string; item_ids: string[] }
export interface MigrationSkipped { id: string; category: string; source: string; verdict: MigrationVerdict; reason: string }
export interface MigrationBatchPlan {
  items: BatchItem[];
  rows: MigrationBatchRow[];
  counts: Record<string, number>;
  remaining: number;
  already_present: number;
  skipped: MigrationSkipped[];
  skipped_total: number;
  unknown_selected: number;
  notes: string[];
  reservations_hidden: boolean;
  /** 1.45 K2: the last row of the batch switches Kea on (only when asked with `enable_kea`). */
  enables_kea?: boolean;
}
export interface MigrationBatchAnswer {
  host_id: string;
  target: "kea";
  interface: string;
  isc_status: "none" | "ok" | "throttled" | "unavailable";
  blocks: MigrationBlock[];
  plan: MigrationBatchPlan | null;
  /** The plan is made from the ISC configuration as read at that moment: after this many seconds it is asked for again. */
  valid_for_s: number;
  /** When the server started planning (epoch seconds): the batch carries it and the server refuses the batch after `valid_for_s`. */
  planned_at: number;
}

/** What the person ticks: the subnet with its ranges and options, and the reservations. (A reservation without an address never moves to Kea: OPNsense refuses it, see the report reason `reservation_without_ip`.) */
export interface MigrationChoice { subnet: boolean; reservations: boolean }

const PERSONAL = ["staticmap", "staticmap_option"];

/**
 * The ids of the report items the choice stands for (an explicit list is always sent: what the page shows is what the server plans). Only items that move
 * (direct, adapted) and carry something to create. The options of an assignment follow the assignment (`params.n` names it).
 */
export function selectionFor(iface: MigrationInterface, choice: MigrationChoice): string[] {
  const moves = iface.items.filter((i) => (i.verdict === "direct" || i.verdict === "adapted") && i.targets.length > 0);
  return moves
    .filter((i) => {
      if (!PERSONAL.includes(i.category)) return choice.subnet;
      return choice.reservations;
    })
    .map((i) => i.id);
}

/** Whether a plan made `seconds` ago is too old to be applied (the ISC configuration may have changed since). */
export function planIsStale(plannedAt: number, validForSeconds: number, now: number): boolean {
  return now - plannedAt >= validForSeconds * 1000;
}

/** The reasons the plan itself gives for leaving an element out (every other reason is a reason of the report). */
export const OWN_SKIP_REASONS = ["not_selected", "dependency_missing", "incomplete_object", "pools_too_long", "no_target"];

/** The translation key for why an element is not in the batch. */
export const skipReasonKey = (reason: string): string => (OWN_SKIP_REASONS.includes(reason) ? `dhcp.migration.skip.${reason}` : `dhcp.migration.reason.${reason}`);

/** The skipped elements counted by reason, the most frequent first (then by code, so the order is stable). */
export function skippedByReason(plan: Pick<MigrationBatchPlan, "skipped">): [string, number][] {
  const counts = new Map<string, number>();
  for (const s of plan.skipped) counts.set(s.reason, (counts.get(s.reason) ?? 0) + 1);
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
}

/** Whether the interface has something this wizard can create: it is switched on, has a network and keeps its DHCP (not off, not without link). */
export const canPlan = (iface: MigrationInterface): boolean => iface.enabled && iface.network !== "" && iface.no_dhcp === "";

/** What the virtual IP choice is for: the DNS server and the router the clients of a network get. */
export type OverrideKind = "dns" | "gateway";

/**
 * Whether the choice of a virtual IP makes sense for this interface and value: only where ISC sends the interface address today (an empty list, or the address
 * itself) and the subnet is created (not an existing one). The server decides again and refuses the rest (422).
 */
export function overrideApplies(iface: MigrationInterface, kind: OverrideKind): boolean {
  if (iface.vips.length === 0) return false;
  const subnet = iface.items.find((i) => i.id === `${iface.key}/network/subnet`);
  if (!subnet || subnet.verdict !== "direct") return false;
  if (subnet.hints.includes("autocollect_filled_on_save")) return true;
  const source = kind === "dns" ? "dnsserver" : "gateway";
  return iface.items.some((i) => i.category === "option" && i.source === source && i.reason === `${kind === "dns" ? "dns" : "gateway"}_default_interface`);
}

/** The choices of the card as the request fields: only an address that is not the interface address is sent ("" = the interface address). */
export function overrideFields(iface: MigrationInterface, dns: string, gateway: string): { dns_override?: Record<string, string>; gateway_override?: Record<string, string> } {
  return {
    ...(dns && overrideApplies(iface, "dns") ? { dns_override: { [iface.key]: dns } } : {}),
    ...(gateway && overrideApplies(iface, "gateway") ? { gateway_override: { [iface.key]: gateway } } : {}),
  };
}

/** What ISC does right now (1.45 H5 e): the answer of `GET .../dhcp/migration/isc-state`. */
export interface MigrationIscState {
  host_id: string;
  state: "clear" | "configured" | "running" | "unknown";
  installed: boolean | null;
  running: boolean | null;
  interfaces: string[];
  interfaces_known: boolean;
}
