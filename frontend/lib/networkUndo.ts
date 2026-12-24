// "Undo" of a DNS or DHCP change (plan 1.44 WP-18, J8/B9): the counter-change, worked out from what the preview showed.
// It is not a roll-back: nothing is written by this module. The result is the starting point of the NORMAL change dialog (preview,
// risks, acknowledgement, approval, audit entry), so a counter-change is held to exactly the rules of any other change.
import type { NetworkAction, NetworkKind } from "@/lib/api";
import { SETTINGS_KINDS } from "@/lib/networkKinds/core";

/** One row of the preview's `changes`: what a field held before and what it holds after (null = nothing / removed). */
export interface PlanChange {
  field: string;
  before: string | null;
  after: string | null;
}

/** What the change dialog opens with: the kind, the action, the object (for an edit or a delete) and the fields to send / to start from. */
export interface UndoChange {
  kind: NetworkKind;
  action: NetworkAction;
  uuid?: string;
  fields: Record<string, string>;
}

/** The kinds of the DNS and DHCP strand and the system rows (tunables, log targets): only these can be undone here (B9). Other kinds wire the network and have their own care. */
export const UNDO_KINDS: ReadonlySet<NetworkKind> = new Set<NetworkKind>([
  "dns_host", "dns_forward", "dns_dot", "dhcp_host", "dhcp_range", "kea_subnet", "kea_reservation", "kea_option", "dnsmasq_option", "dnsmasq_boot", "dnsmasq_tag",
  "dns_host_alias", "dns_acl", "dnsmasq_domain", "unbound_settings", "dnsmasq_settings", "kea_settings", "kea_peer", "kea_ctrl_agent", "kea_ddns",
  "dhcrelay_relay", "dhcrelay_dest",      // 1.46 V3a: not part of a batch (D6), but taken back one change at a time
  "tunable", "syslog_destination",        // 1.47 B-5: the system rows (own tunables, log targets) are plain objects; the counter-change goes through the same protection rules
]);

/**
 * The change that takes back `action` on `kind`, or null when there is none to offer.
 *  add -> del of the object that was created (`resultUuid`, from the answer of the firewall)
 *  set -> set with the values the changed fields had before (a field that had no value is cleared)
 *  del -> add with the values the object had (`before` of the preview); nothing the firewall deletes along with it comes back
 * `uuid` is the object of an edit or delete; `changes` are the rows of the preview that was applied.
 */
export function inverseChange(
  kind: NetworkKind,
  action: NetworkAction,
  uuid: string | null | undefined,
  resultUuid: string | null | undefined,
  changes: PlanChange[],
): UndoChange | null {
  if (!UNDO_KINDS.has(kind)) return null;
  if (SETTINGS_KINDS.has(kind) && action !== "set") return null;      // a settings object is never added or deleted
  if (action === "add") return resultUuid ? { kind, action: "del", uuid: resultUuid, fields: {} } : null;
  if (action === "set") {
    // a settings object has no uuid: its counter-change is a set of the old values, on the same (only) object
    if (!uuid && !SETTINGS_KINDS.has(kind)) return null;
    const fields = Object.fromEntries(changes.filter((c) => c.before !== c.after).map((c) => [c.field, c.before ?? ""]));
    return Object.keys(fields).length > 0 ? { kind, action: "set", ...(uuid ? { uuid } : {}), fields } : null;
  }
  if (action === "del") {
    const fields = Object.fromEntries(changes.filter((c) => c.before !== null && c.before !== "").map((c) => [c.field, c.before as string]));
    return Object.keys(fields).length > 0 ? { kind, action: "add", fields } : null;
  }
  return null;
}

// ── Undo from the change history (1.44 Phase 2, P2-21) ─────────────────────────────────────────────────────────────────────────
// The server works the counter-change out of what the history stored and checks that nobody changed the object since (GET .../network/undo/<entry>);
// what it answers is opened in the normal dialogs, so preview, confirmation, approval and history entry are those of any change.

/** One counter-change as the server sends it. A reservation of a batch may name a subnet of an earlier row as "$ref:<row>". */
export interface UndoItem {
  kind: NetworkKind;
  action: NetworkAction;
  uuid: string | null;
  fields: Record<string, string>;
}

export interface NetworkUndoPlan {
  source: "single" | "batch";
  event_id: string;
  host_id: string;
  host_name: string;
  /** When the change that is taken back was made. */
  created_at: string;
  /** The name of the batch (empty for a single change). */
  label: string;
  items: UndoItem[];
  /** An object comes back that OPNsense deleted together with others: the alias names of a host override do not return. */
  lossy: boolean;
}

/** The part of a history step that decides whether "Undo" is offered. The server decides again and refuses with a reason. */
export interface UndoCandidate {
  kind: string;
  action: string;
  status: string;
  host_id: string | null;
  details?: Record<string, unknown> | null;
}

/** A finished DNS/DHCP change of one firewall, or the entry of a finished batch. A row of a batch is taken back with its batch, never alone. */
export function undoOffered(step: UndoCandidate): boolean {
  if (!step.host_id || (step.status !== "applied" && step.status !== "unverified")) return false;
  if (step.kind === "network_batch") return step.action === "batch.execute";
  if (step.kind !== "network" || step.details?.batch_id) return false;
  const [kind, action] = step.action.split(".");
  if (SETTINGS_KINDS.has(kind) && action !== "set") return false;       // a settings object is never added or deleted
  return UNDO_KINDS.has(kind as NetworkKind) && (action === "add" || action === "set" || action === "del");
}

/** The change dialog's start for the counter-change of a single change. */
export function undoChangeOf(item: UndoItem): UndoChange {
  return { kind: item.kind, action: item.action, uuid: item.uuid ?? undefined, fields: item.fields };
}

/** The reasons the server refuses with (`reason` of 409 NETWORK_UNDO_REFUSED); each has a text under network.undo.refused.<reason>. */
export const UNDO_REASONS = [
  "wrong_kind", "not_applied", "part_of_batch", "no_object", "no_data", "secret", "too_many",
  "changed_since", "gone", "exists", "already_undone", "value_taken", "referenced", "bad_marker", "marker_mismatch", "parent_gone",
] as const;

/** The words for a refusal of the plan, or null when the error is something else (then the caller shows its generic text). Rows are counted from 1. */
export function undoRefusalText(t: (key: string, params?: Record<string, string>) => string, error: unknown): string | null {
  const e = error as { code?: string; params?: Record<string, unknown> } | null;
  if (!e || e.code !== "NETWORK_UNDO_REFUSED") return null;
  const reason = String(e.params?.reason ?? "");
  if (!(UNDO_REASONS as readonly string[]).includes(reason)) return null;
  const row = e.params?.row;
  const text = t(`network.undo.refused.${reason}`, { fields: String(e.params?.fields ?? "") });
  return typeof row === "number" ? `${t("network.undo.refusedRow", { row: String(row + 1) })} ${text}` : text;
}

/** Runs a change with the history entry it takes back (`undoOf`). The marker is an extra (it keeps "Undo" from being offered twice); a change that is the right counter-change
 *  in substance but not byte for byte what the server worked out (`marker_mismatch`, `bad_marker`) is still written, without the marker: the person asked for the undo and
 *  must not be left with an error for the sake of a mark in the history (RV30). Any other refusal (`already_undone`, ...) is passed on. */
export async function runMarked<T>(run: (undoOf?: string) => Promise<T>, undoOf?: string): Promise<T> {
  if (!undoOf) return run();
  try {
    return await run(undoOf);
  } catch (error) {
    const e = error as { code?: string; params?: Record<string, unknown> } | null;
    if (e?.code === "NETWORK_UNDO_REFUSED" && (e.params?.reason === "marker_mismatch" || e.params?.reason === "bad_marker")) return run();
    throw error;
  }
}
