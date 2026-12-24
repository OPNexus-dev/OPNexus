// Types and pure helpers of the batch change (1.44 Phase 2, P2-06): up to 100 DNS/DHCP changes of ONE firewall, checked together and applied in one go.
// New types of the batch and CSV packages go here, not into lib/api.ts (plan 1.44, section 3.1); the calls sit in the `// ── Network batch/CSV (1.44 P2)` block of api.ts.
import type { NetworkAction, NetworkKind, NetworkRisk } from "@/lib/api";
import type { HaSyncHint } from "@/lib/haSync";

type Translate = (key: string, params?: Record<string, string>) => string;

/** The most rows one batch may have (the server refuses more: 422 NETWORK_BATCH_INVALID, reason too_many). */
export const BATCH_MAX_ITEMS = 100;

/** The kinds a batch may carry (the server holds the same list and refuses every other kind with `kind_not_allowed`). */
export const BATCH_KINDS: readonly NetworkKind[] = ["dns_host", "dns_forward", "dns_dot", "dhcp_host", "dhcp_range", "kea_subnet", "kea_reservation", "kea_option", "kea_peer", "kea_settings", "kea_ctrl_agent", "unbound_settings", "dnsmasq_settings"];

/** 1.45 K2: the settings objects among them: ONE per firewall (no uuid, only "set"), at most one row each, always the LAST rows of a batch. */
export const BATCH_SETTINGS_KINDS: readonly NetworkKind[] = ["kea_settings", "kea_ctrl_agent", "unbound_settings", "dnsmasq_settings"];

export type BatchSource = "csv" | "migration" | "undo" | "api";

export interface BatchItem {
  kind: NetworkKind;
  action: NetworkAction;
  /** Set and delete name the object; an add has none. */
  uuid?: string | null;
  /** A Kea reservation may name the subnet, and a Kea subnet its own options (a comma separated list), an EARLIER row of the same batch adds as "$ref:<row>" (row counted from 0, as the server counts). */
  fields: Record<string, string>;
}

export interface BatchRequest {
  items: BatchItem[];
  source?: BatchSource;
  /** A name for the history (at most 120 characters). Decides nothing. */
  label?: string;
  /** The history entry this batch takes back (P2-21): the server checks it at execute and writes it to the audit row; a second undo of the entry is refused. */
  undo_of?: string;
  /** Source "migration": when the server made the plan (epoch seconds, from the plan answer). The server refuses an older batch, at preview and at execute. */
  planned_at?: number;
  /** 1.45 K2: write and read back the rows but do not apply them; the apply is its own call (`api.applyNetworkBatch`). Kea rows only. */
  defer_apply?: boolean;
}

export interface BatchGroup {
  code: string;
  params: Record<string, string>;
  /** The rows the code applies to (counted from 0); empty for a finding about the whole batch. */
  rows: number[];
}

export interface BatchRowError { code: string; params: Record<string, string> }

export interface BatchRow {
  index: number;
  kind: NetworkKind;
  action: NetworkAction;
  uuid: string | null;
  verdict: "new" | "change" | "same" | "error";
  changes: { field: string; before: string | null; after: string | null }[];
  labels?: Record<string, Record<string, string>>;
  risks: NetworkRisk[];
  warnings: NetworkRisk[];
  blocks: NetworkRisk[];
  error: BatchRowError | null;
  ref: { field: string; index: number } | null;
  /** Every reference of the row (a Kea subnet lists several own options); `ref` is the first. Absent from an older server. */
  refs?: { field: string; index: number }[];
  /** The fields a delete cannot bring back (names only). */
  lossy_fields: string[];
}

export interface BatchPreview {
  /** null while a row has an error: such a batch cannot be applied. */
  token: string | null;
  can_execute: boolean;
  requires_acknowledgement: boolean;
  host_id: string;
  host_name: string;
  management_device: string | null;
  rows: BatchRow[];
  risks: BatchGroup[];
  warnings: BatchGroup[];
  blocks: BatchGroup[];
  services: string[];
  ha: Record<string, { role: string; source_host: string | null }>;
  counts: { rows: number; new: number; change: number; same: number; error: number; writes: number };
  revisions_max: number;
  budget_s: number;
  /** The batch was asked to save without applying (`defer_apply`). */
  deferred?: boolean;
}

export interface BatchResult {
  /** `saved` (1.45 K2): written and read back, NOT applied yet (a deferred batch waits for `api.applyNetworkBatch`). */
  status: "applied" | "unverified" | "saved";
  batch_id: string;
  backup_id: string;
  /** RV30: the history entry of this batch; `inverseBatch` passes it as `undo_of`, so the history marks the batch as taken back. */
  event_id?: string | null;
  /** Row (counted from 0) -> UUID of the object the row added. */
  created: Record<string, string>;
  rows: { index: number; kind: NetworkKind; action: NetworkAction; uuid: string | null; verified: boolean | null; mismatches: string[] }[];
  apply: Record<string, string>;
  verified: boolean;
  unverified_rows: number[];
  duration_ms: number;
  /** 1.46: the sync items whose partner does not have this batch yet (this firewall is their source). */
  ha_sync?: HaSyncHint[] | null;
}

/** The answer of the apply of a saved batch. */
export interface BatchApplied {
  status: "applied" | "unverified";
  batch_id: string;
  apply: Record<string, string>;
  duration_ms: number;
}

/** The reference a reservation row uses for the subnet an earlier row adds. */
export const batchRef = (row: number): string => `$ref:${row}`;

/** A row as the reader counts it: from 1, like a spreadsheet. The server counts from 0. */
export const rowNumber = (index: number): number => index + 1;

/** What can be said about a batch before any request is made (the server says the same, with the same reasons). null = nothing against it. */
export function batchTooBig(items: readonly BatchItem[]): "empty" | "too_many" | null {
  if (items.length === 0) return "empty";
  return items.length > BATCH_MAX_ITEMS ? "too_many" : null;
}

/** The codes of every risk of the batch, once each, in the order the server named them: what the person was shown, and what the server wants back (NETWORK_ACK_STALE). */
export const shownRiskCodes = (plan: Pick<BatchPreview, "risks">): string[] => [...new Set(plan.risks.map((g) => g.code))];

/** The text of a risk, warning or block of a batch. The parameters of a group are those of its first row; a parameter the code does not carry is shown as a dash. */
export function batchParams(t: Translate, entry: { params: Record<string, string> }): Record<string, string> {
  const params: Record<string, string> = { ip: "–", mac: "–", subnet: "–", count: "–", fields: "–", hosts: "–", source: "–", batch_id: "–", services: "–", ...entry.params };
  if (typeof params.service === "string" && params.service) {
    const key = `network.service.${params.service}`;
    const name = t(key);
    params.service = name === key ? params.service : name;
  }
  return params;
}

/** Where a group applies: "rows 2, 5" (counted from 1), or "whole batch" for a finding that belongs to no row. `numbers`: what each row is called
 *  instead of its position - the line of the file for a CSV import (P2-19). */
export function groupWhere(t: Translate, group: Pick<BatchGroup, "rows">, numbers?: readonly number[]): string {
  if (group.rows.length === 0) return t("network.batch.noRows");
  const shown = group.rows.slice(0, 8).map((i) => numbers?.[i] ?? rowNumber(i)).join(", ");
  return t(numbers ? "network.batch.lines" : "network.batch.rows", { rows: group.rows.length > 8 ? `${shown} …` : shown, n: String(group.rows.length) });
}

/** The words for a row's error: the single change's own error text if it is one of the firewall's codes, else the batch's own, else the bare code. */
export function rowErrorText(t: Translate, error: BatchRowError): string {
  if (error.code === "ref_target_error") return t("network.batch.refTargetError", { index: String(rowNumber(Number(error.params.index))) });
  const key = `errors.${error.code}`;
  const text = t(key, error.params);
  return text === key ? t("network.batch.unknownError", { code: error.code }) : text;
}

/** One line for what a row does: the changed fields and their new value ("hostname=host-a.example.test"), a delete as the object's own values. */
export function rowSummary(row: Pick<BatchRow, "action" | "changes" | "labels" | "ref">, fieldName: (field: string) => string, cleared = "–", flag?: (field: string, value: string) => string | null): string {
  const parts = row.changes.map((c) => {
    const value = row.action === "del" ? c.before : c.after;
    const label = value ? row.labels?.[c.field]?.[value] : null;
    // A field that a change EMPTIES is named as such, not shown with the dash of "was empty"
    return `${fieldName(c.field)}=${label ?? (value ? flag?.(c.field, value) ?? value : (row.action === "del" ? "–" : cleared))}`;
  });
  return parts.join(", ");
}

/** The apply button: only for a batch the server says can run, once its risks are acknowledged by typing the firewall's name. */
export function canApplyBatch(plan: BatchPreview | null, state: { busy: boolean; acknowledged: boolean; typedHost: string; hostName: string }): boolean {
  if (!plan || state.busy || !plan.can_execute || !plan.token) return false;
  return !plan.requires_acknowledgement || (state.acknowledged && state.typedHost === state.hostName);
}

/** Seconds to wait after a throttled preview (429 NETWORK_BATCH_THROTTLED), or null for any other error. */
export function throttleWait(error: unknown): number | null {
  const e = error as { code?: string; params?: Record<string, string> } | null;
  if (!e || e.code !== "NETWORK_BATCH_THROTTLED") return null;
  const wait = Number(e.params?.wait);
  return Number.isFinite(wait) && wait > 0 ? wait : 5;
}

/**
 * The batch that takes back a batch just applied (P2-21): the rows that were written, last row first, each as its counter-change.
 *  add -> delete the object the firewall made (`result.created`)   set -> the fields that changed, back to their old values
 *  del -> add the object again with its old values; nothing the firewall deleted along with it comes back
 * A subnet that comes back before a reservation that named it gives the reservation a "$ref:<row>" (the subnet's uuid is new). null when a written
 * row cannot be taken back (an add without a known uuid): a half undo would be worse than none. Nothing is sent from here: the result is the start of the
 * normal batch dialog.
 */
export function inverseBatch(
  plan: Pick<BatchPreview, "rows">,
  result: Pick<BatchResult, "rows" | "created" | "event_id">,
  label = "",
): BatchRequest | null {
  const items: BatchItem[] = [];
  const oldUuid = new Map<BatchItem, string>();      // a re-added object: the uuid it had before (a reservation may still name it)
  for (const written of [...result.rows].sort((a, b) => b.index - a.index)) {
    const row = plan.rows.find((r) => r.index === written.index);
    if (!row || !BATCH_KINDS.includes(row.kind)) return null;
    if (row.action === "add") {
      const uuid = result.created[String(row.index)] ?? written.uuid;
      if (!uuid) return null;
      items.push({ kind: row.kind, action: "del", uuid, fields: {} });
    } else if (row.action === "set") {
      const fields = Object.fromEntries(row.changes.filter((c) => c.before !== c.after).map((c) => [c.field, c.before ?? ""]));
      // a settings object has no uuid (one per firewall)
      if (Object.keys(fields).length > 0 && (row.uuid || BATCH_SETTINGS_KINDS.includes(row.kind))) items.push({ kind: row.kind, action: "set", ...(row.uuid ? { uuid: row.uuid } : {}), fields });
    } else {
      const fields = Object.fromEntries(row.changes.filter((c) => c.before !== null && c.before !== "").map((c) => [c.field, c.before as string]));
      if (Object.keys(fields).length === 0) return null;
      const item: BatchItem = { kind: row.kind, action: "add", fields };
      items.push(item);
      if (row.uuid) oldUuid.set(item, row.uuid);
    }
  }
  if (items.length === 0) return null;
  // The settings rows are the LAST rows of a batch (the server refuses another order): the counter-batch starts from the last row, so they move to the end.
  items.sort((a, b) => Number(BATCH_SETTINGS_KINDS.includes(a.kind)) - Number(BATCH_SETTINGS_KINDS.includes(b.kind)));
  // A subnet that was deleted and comes back is added BEFORE the reservations that named it, and they name its row.
  for (const [kind, field, target] of [["kea_reservation", "subnet", "kea_subnet"]] as const) {
    const back = new Map(items.filter((i) => i.kind === target && oldUuid.has(i)).map((i) => [oldUuid.get(i) as string, i]));
    // a reservation that is added back, or set back to a subnet that was deleted later in the batch
    const pointing = () => items.filter((i) => i.kind === kind && (i.action === "add" || i.action === "set") && back.has(i.fields[field]));
    for (const item of pointing()) {
      const subnet = back.get(item.fields[field]);
      if (subnet && items.indexOf(subnet) > items.indexOf(item)) {
        items.splice(items.indexOf(subnet), 1);
        items.splice(items.indexOf(item), 0, subnet);
      }
    }
    for (const item of pointing()) {
      const subnet = back.get(item.fields[field]);
      if (subnet) item.fields = { ...item.fields, [field]: batchRef(items.indexOf(subnet)) };
    }
  }
  return { items, source: "undo", label: label.slice(0, 120), ...(result.event_id ? { undo_of: result.event_id } : {}) };
}
