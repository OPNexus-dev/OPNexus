// 1.45 K3: "copy the configuration to the partner now" - the trigger of OPNsense's own config sync (backend: ha_sync_restart_service).
import type { NetworkRisk } from "@/lib/api";
import { riskParams } from "@/lib/networkPreview";

/** The sync items OPNexus can trigger (the server accepts exactly these; the service name of the firewall never comes from here). */
export type HaSyncItem = "kea" | "dhcrelay" | "unbound" | "dnsmasq";

/** The wording of an item: the DHCP relay, Unbound and Dnsmasq have their own texts (`hasync.relay.<name>`, `hasync.unbound.<name>`, `hasync.dnsmasq.<name>`), Kea's are shared (`hasync.<name>`). */
const WORDING: Record<HaSyncItem, string> = { kea: "", dhcrelay: "relay.", unbound: "unbound.", dnsmasq: "dnsmasq." };
export const syncKey = (item: HaSyncItem, name: string) => `hasync.${WORDING[item]}${name}`;

/** The suffix of the block texts of an item (`hasync_not_source_receiver_relay`, ..._unbound, ..._dnsmasq); none for Kea. */
const BLOCK_SUFFIX: Record<string, string> = { dhcrelay: "_relay", unbound: "_unbound", dnsmasq: "_dnsmasq" };

/** The item that carries a category of the drift check (the table of the network comparison): DNS records and forwards travel with Unbound, DHCP hosts and ranges with Dnsmasq, Kea objects with Kea. */
export const ITEM_OF_CATEGORY: Record<string, HaSyncItem> = {
  dns_hosts: "unbound", dns_forwards: "unbound", dhcp_hosts: "dnsmasq", dhcp_ranges: "dnsmasq",
  kea_subnets: "kea", kea_reservations: "kea", kea_ha: "kea",
};

/** What the change dialogs get back (`ha_sync`): the items whose partner does not have the change yet. */
export interface HaSyncHint {
  item: HaSyncItem;
  receivers: string[];
  /** Only with "sync automatically after changes" on for the cluster: what OPNexus did itself right after the change. */
  auto?: HaSyncAuto;
}

/** The outcome of the automatic sync. `skipped`: it was not started (reason: approval, blocked, needs_review, running, maintenance, error or an error code); `failed`: started and
 *  went wrong (reason: the error code, the audit entry says more); `applied` / `unverified`: it ran, `effect` says whether the change arrived. `warnings` and `pending` are what the
 *  preview of the click shows (kept for `needs_review`, `applied` and `unverified`); `backup_id`: the way back of the partner when the outcome of the trigger is unclear. */
export interface HaSyncAuto {
  status: "applied" | "unverified" | "skipped" | "failed";
  reason: string | null;
  effect?: HaSyncEffect | null;
  partner_state?: Record<string, string>;
  mismatches?: string[];
  warnings?: NetworkRisk[];
  pending?: HaSyncPending | null;
  backup_id?: string;
}

/** One area of the sync preview: what is pending in it (keys and counts only, never a value). `item` is the sync id of OPNsense (dnsresolver, kea, ...). */
export interface HaSyncArea {
  item: string;
  pending: number;
  overdue: number;
  other: number;
  rows: { category: string; key: string; status: string; /** the entry was deleted on the sync source: the sync will REMOVE it from the partner */ removed?: boolean }[];
  more: number;
}

export interface HaSyncPending {
  readable: boolean;
  areas: HaSyncArea[];
  /** ticked areas the comparison does not know: copied too, but their differences are not listed */
  unlisted: string[];
}

/** Did the sync bring it over? `arrived` is null when nothing could be read. */
export interface HaSyncEffect {
  arrived: boolean | null;
  remaining: { category: string; key: string; status: string }[];
  remaining_count: number;
  /** Of those, the entries OPNsense will not remove from the partner (this firewall has none left in that area). */
  left_on_partner?: number;
  answers: { host: string; name: string; type: string; answered: boolean | null }[];
  /** Receivers whose resolver was NOT asked for the new names, and why (`port`: dnsmasq answers on another port than 53, `dns_off`, `service_off`, `unreadable`). */
  not_asked?: { host: string; reason: "port" | "dns_off" | "service_off" | "unreadable" }[];
  reasons: ("still_different" | "not_answered" | "drift_unreadable")[];
}

export interface HaSyncPreview {
  token: string;
  item: HaSyncItem;
  service: string;
  host_id: string;
  host_name: string;
  receivers: string[];
  /** Every ticked sync item of the source: the trigger copies ALL of them, not only the one asked for. */
  ticked: string[];
  pending?: HaSyncPending | null;
  risks: NetworkRisk[];
  warnings: NetworkRisk[];
  blocks: NetworkRisk[];
  requires_acknowledgement: boolean;
  can_execute: boolean;
}

export interface HaSyncResult {
  status: "applied" | "unverified";
  item: HaSyncItem;
  service: string;
  receivers: string[];
  /** receiver name -> state of its Kea service (or of its relays) after the trigger (running, stopped, disabled, ...) */
  partner_state: Record<string, string>;
  backup_ids: Record<string, string>;
  verified: boolean;
  mismatches: string[];
  effect?: HaSyncEffect | null;
}

/**
 * The text of a block of the sync preview. `hasync_not_source` carries the role the server found as a raw word (source, receiver, none, unknown): the text is
 * chosen by it instead of printing the word, so no English raw value shows in German and no bracket stays empty.
 */
export function blockText(t: (key: string, params?: Record<string, string>) => string, block: NetworkRisk): string {
  // the server names the item in these two blocks for every item but Kea (nothing for Kea: its texts stay as they are)
  const relay = BLOCK_SUFFIX[String(block.params.item ?? "")] ?? "";
  if (block.code === "hasync_not_source") {
    const role = String(block.params.role ?? "");
    const source = String(block.params.source ?? "");
    if (role === "receiver" && source) return t(`network.blocks.hasync_not_source_receiver${relay}`, { source });
    if (role === "unknown") return t(`network.blocks.hasync_not_source_unknown${relay}`);
    return t(`network.blocks.hasync_not_source${relay}`);
  }
  if (block.code === "hasync_no_receiver" && relay) return t(`network.blocks.hasync_no_receiver${relay}`);
  return t(`network.blocks.${block.code}`, riskParams(t, block));
}

/** A row of the network comparison, as far as the banner needs it. */
export interface DriftRowLike {
  category: string;
  key: string;
  status: string;
  sync_receivers?: string[];
}

export interface WaitingArea {
  item: HaSyncItem;
  count: number;
  overdue: number;
  receivers: string[];
}

/**
 * What waits for the sync on the firewall `hostName`, per item it can trigger: the rows of the comparison that are "sync pending" or "overdue" and whose receivers
 * do not include this firewall (it is their source). Counts only; the keys stay in the table of the comparison.
 */
export function waitingForSync(rows: DriftRowLike[], hostName: string): WaitingArea[] {
  const out = new Map<HaSyncItem, WaitingArea>();
  for (const r of rows) {
    const item = ITEM_OF_CATEGORY[r.category];
    if (!item || (r.status !== "sync_pending" && r.status !== "sync_overdue")) continue;
    const receivers = r.sync_receivers ?? [];
    if (receivers.length === 0 || receivers.includes(hostName)) continue;
    const area = out.get(item) ?? { item, count: 0, overdue: 0, receivers: [] };
    area.count += 1;
    if (r.status === "sync_overdue") area.overdue += 1;
    area.receivers = Array.from(new Set([...area.receivers, ...receivers]));
    out.set(item, area);
  }
  return Array.from(out.values());
}
