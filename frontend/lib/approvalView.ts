import type { ApprovalCannotDecide, ApprovalDecision, ApprovalRequest, ApprovalStatus } from "@/lib/api";
import type { BadgeTone } from "@/components/ui/Badge";

// What the pages of the approvals (R18, F2) need to turn what the server sends into something to look at. No component and no network in here.

/** The states in which a request is still waiting for something (the list of "open"); everything else is history. */
export const OPEN_STATUSES: ApprovalStatus[] = ["open"];
export const isPending = (r: Pick<ApprovalRequest, "status">) => r.status === "open";

export const STATUS_TONE: Record<ApprovalStatus, BadgeTone> = {
  open: "warning", approved: "info", executed: "success", failed: "danger", rejected: "danger", withdrawn: "neutral", expired: "neutral", stale: "danger",
};

/** The request as a filter value of the list: what the segment "waiting for me | mine | all" asks the server and what is filtered here. */
export type ApprovalView = "waiting" | "mine" | "all";

/** Pages of the objects a request is about (the item's `object_kind` as the server's register names it). */
const KIND_PAGE: Record<string, string> = {
  rule: "/rules", alias: "/aliases", category: "/categories", port_forward: "/nat", one_to_one: "/nat/one-to-one", npt: "/nat/npt", outbound_nat: "/nat/outbound",
  hierarchy_rule: "/policy-hierarchy", hierarchy_group: "/policy-hierarchy", rule_order: "/rules",
  ipsec: "/ipsec", openvpn: "/openvpn", wireguard: "/wireguard",
  certificate: "/certificates/trust", acme_account: "/certificates/acme", acme_request: "/certificates/acme", network: "/network/interfaces",
  guarded_change: "/guarded-change",
};
export function objectPage(kind: string): string | null {
  return KIND_PAGE[kind] ?? null;
}

/** "rules.deploy" -> its kind prefix, to ask which noun and which confirm call belong to it. */
export const routeGroup = (routeKey: string) => routeKey.split(".")[0];

/** The key of the sentence for the list line: the server sends `approvals.summary.<route_key>` and its parameters; an unknown key falls back to a generic line. */
export function summaryKey(request: Pick<ApprovalRequest, "summary" | "route_key">): { key: string; params: Record<string, string> } {
  const code = request.summary?.code;
  const params = { ...(request.summary?.params ?? {}) } as Record<string, string>;
  if (code && code.startsWith("approvals.summary.")) return { key: code, params };
  return { key: `approvals.summary.${request.route_key}`, params };
}

export function hasRoute(routeKey: string, ...groups: string[]): boolean {
  return groups.includes(routeGroup(routeKey));
}
/** A network change or a batch change: both are shown with their findings by name and both need the typed firewall name for a risk. */
// A change that restarts a service and asks for the tick and the firewall's name: network changes, batches, the sync trigger (1.45 K3) and forgetting a Kea lease (1.46 K6).
export const isNetwork = (routeKey: string) => routeKey === "network.execute" || routeKey === "network.batch_execute" || routeKey === "ha_sync.restart" || routeKey === "dhcp_lease.delete";
export const isSecretTicket = (routeKey: string) => routeKey === "fw_accounts.secret_ticket";
export const isVpn = (routeKey: string) => hasRoute(routeKey, "ipsec", "openvpn", "wireguard");

// ── the picture of a change ────────────────────────────────────────────────────────────────────────────────────────────────────

export interface Change { field: string; before: unknown; after: unknown; kind?: string; names?: Record<string, string>; personal_hidden?: boolean }
export interface ChangeHost { key: string; hostId: string | null; name: string; action: string | null; message: string | null; changes: Change[] }
/** A warning or a finding of a plan: prose (policy plans) or a code with parameters (network changes, written by the front end). */
export interface Notice { text: string | null; code: string | null; params: Record<string, string> }
export interface ChangeSection {
  key: string;
  /** The object a bulk request item is about; null for a request of one object. */
  title: string | null;
  hosts: ChangeHost[];
  /** Changes without a firewall of their own (a network change reads them from the one firewall it is about). */
  changes: Change[];
  warnings: Notice[];
  blocks: Notice[];
  risks: Notice[];
  requiresAcknowledgement: boolean;
  /** The picture of a network change (its field names and findings have their own texts). */
  network: boolean;
}

const asList = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const asText = (v: unknown): string | null => (typeof v === "string" && v ? v : null);
const asRecord = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});

function changesOf(v: unknown): Change[] {
  return asList(v).map(asRecord).filter((c) => typeof c.field === "string").map((c) => ({
    field: c.field as string, before: c.before, after: c.after,
    ...(typeof c.kind === "string" ? { kind: c.kind } : {}),
    ...(c.personal_hidden === true ? { personal_hidden: true } : {}),
    ...(c.names && typeof c.names === "object" ? { names: Object.fromEntries(Object.entries(asRecord(c.names)).map(([k, v]) => [k, String(v)])) } : {}),
  }));
}

function noticesOf(v: unknown): Notice[] {
  return asList(v).map((x): Notice => {
    if (typeof x === "string") return { text: x, code: null, params: {} };
    const r = asRecord(x);
    const params = Object.fromEntries(Object.entries(asRecord(r.params)).map(([k, val]) => [k, String(val)]));
    return { text: asText(r.message), code: asText(r.code), params };
  }).filter((n) => n.text || n.code);
}

function sectionOf(preview: unknown, title: string | null, key: string): ChangeSection {
  const p = asRecord(preview);
  const hosts: ChangeHost[] = asList(p.hosts).map((h, i) => {
    // The plans list firewalls as objects with their changes; the short statement of other kinds only names them.
    if (typeof h === "string") return { key: `${key}:${i}`, hostId: null, name: h, action: null, message: null, changes: [] };
    const r = asRecord(h);
    const name = asText(r.host_name) ?? asText(r.name) ?? asText(r.host_id) ?? "?";
    return { key: `${key}:${asText(r.host_id) ?? i}`, hostId: asText(r.host_id), name, action: asText(r.action), message: asText(r.message), changes: changesOf(r.changes) };
  });
  // A batch change lists its rows ("1 · dns_host · add") with the changes of each, where a single change has its `changes` at the top.
  asList(p.rows).map(asRecord).filter((r) => typeof r.index === "number" && typeof r.kind === "string").forEach((r) => {
    const error = asRecord(r.error);
    hosts.push({ key: `${key}:row${r.index}`, hostId: null, name: `${(r.index as number) + 1} · ${r.kind} · ${asText(r.action) ?? "?"}`, action: asText(r.action),
      message: asText(error.code), changes: changesOf(r.changes) });
  });
  return {
    key, title, hosts, changes: changesOf(p.changes), warnings: noticesOf(p.warnings), blocks: noticesOf(p.blocks), risks: noticesOf(p.risks),
    requiresAcknowledgement: p.requires_acknowledgement === true, network: p.can_execute !== undefined,
  };
}

/**
 * The picture of what a request would roll out, in one shape for every kind of request. A bulk request carries one plan per object
 * (`items: [{object, preview}]`), the plans of the policy objects list their firewalls with `changes: [{field, before, after}]`, a
 * network change carries its `changes` at the top, and the other kinds only name their firewalls.
 */
export function changeSections(preview: unknown): ChangeSection[] {
  const p = asRecord(preview);
  if (Array.isArray(p.items)) {
    return p.items.map(asRecord).map((item, i) => sectionOf(item.preview, asText(item.object) ?? `#${i + 1}`, `item${i}`));
  }
  return [sectionOf(p, null, "main")];
}

// The fields of a firewall account in the order a reader looks for them: who it is first, then what it may do (RV3, R6). Other fields keep the order the server sent, after these.
const ACCOUNT_FIELD_ORDER = ["name", "descr", "email", "comment", "disabled", "expires", "shell", "priv", "group_memberships", "authorizedkeys"];

const isEmptyValue = (v: unknown) => v === null || v === undefined || v === "" || (Array.isArray(v) && v.length === 0);

/**
 * The rows of a field table as they are worth reading: a row whose value is empty before AND after is no change (the firewall has no value and the request sets none)
 * and is left out, except one whose values are hidden from this reader; the rows of a firewall account come in a fixed order (identity first), every other kind keeps its order.
 */
export function tidyChanges(changes: Change[]): Change[] {
  const rows = changes.filter((c) => c.personal_hidden === true || !(isEmptyValue(c.before) && isEmptyValue(c.after)));
  if (!rows.some((c) => ACCOUNT_FIELD_ORDER.includes(c.field))) return rows;
  const rank = (c: Change) => { const i = ACCOUNT_FIELD_ORDER.indexOf(c.field); return i < 0 ? ACCOUNT_FIELD_ORDER.length : i; };
  return rows.map((c, i) => ({ c, i })).sort((a, b) => rank(a.c) - rank(b.c) || a.i - b.i).map(({ c }) => c);
}

/** How a value of a change is shown: empty as a dash, text as it is, anything else in its plain form. */
export function showValue(v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  try { return JSON.stringify(v); } catch { return String(v); }
}

/** A firewall's changes are worth showing as a table. */
export const hasChanges = (s: ChangeSection) => s.changes.length > 0 || s.hosts.some((h) => h.changes.length > 0);

// ── what the decision may be ────────────────────────────────────────────────────────────────────────────────────────────────────

/** The reason for a grey "Approve" button, as a key of the catalog (with the missing right as a parameter where there is one). */
export function cannotDecideKey(reason: ApprovalCannotDecide | null | undefined): string {
  switch (reason) {
    case "own_request": return "approvals.decide.cannot.own_request";
    case "permission": return "approvals.decide.cannot.permission";
    case "not_open": return "approvals.decide.cannot.not_open";
    case "expired": return "approvals.decide.cannot.expired";
    case "stale": return "approvals.decide.cannot.stale";
    case "requester_invalid": return "approvals.decide.cannot.requester_invalid";
    default: return "approvals.decide.cannot.unknown";
  }
}

/** The answers of the approval that put the request back to "open" (nothing was written): the decision is made again after the acknowledgement or later. */
export const RETRY_CODES = [
  "MANAGEMENT_PATH_AT_RISK", "NETWORK_ACK_REQUIRED", "NETWORK_ACK_STALE", "OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY", "OPEN_RESTORE_BLOCKS_DEPLOY",
  "OPEN_CLEANUP_BLOCKS_DEPLOY", "OPEN_ORDER_CHANGE_BLOCKS_DEPLOY", "FIREWALL_HOLDS_UNAPPLIED_CHANGE", "OFFENES_DEPLOYMENT_ZUERST_BESTAETIGEN_ODER_ROLLBACK_KLAEREN",
];

// ── after the roll-out ──────────────────────────────────────────────────────────────────────────────────────────────────────────

export interface ResultDeployment { hostId: string | null; hostName: string; status: string; revertDeadline: string | null; message: string | null }

/** The deployments of a finished roll-out, as far as the server kept them. */
export function deploymentsOf(result: ApprovalDecision["result"] | ApprovalRequest["result"] | undefined): ResultDeployment[] {
  return asList(result?.summary?.deployments).map(asRecord).map((d) => ({
    hostId: asText(d.host_id), hostName: asText(d.host_name) ?? asText(d.host_id) ?? "?", status: asText(d.status) ?? "", revertDeadline: asText(d.revert_deadline), message: asText(d.message),
  }));
}

/** RV27: rolled out, but at least one firewall refused or failed (status "error" or "failed"): the request must not read as a plain success. */
export const refusedByFirewall = (deployments: ResultDeployment[]) => deployments.some((d) => d.status === "error" || d.status === "failed");

/** A roll-out that was taken back by the automatic revert: at least one firewall is "reverted" and none is still waiting (RV19: the request is no longer "Rolled out"). */
export const takenBackAutomatically = (deployments: ResultDeployment[]) => deployments.some((d) => d.status === "reverted") && !deployments.some((d) => d.status === "pending");

/** The deployments that wait for a confirmation: still "pending" and the window of the automatic revert has not run out (by the clock of this browser). */
export const awaitingConfirmation = (d: ResultDeployment, now: number = Date.now()) => d.status === "pending" && secondsUntil(d.revertDeadline, now) !== 0;

/** Still "pending" although the window ran out: the server takes the change back within seconds (RV15a H1: "Confirm" would report a success for a change that is reverted). */
export const windowRanOut = (d: ResultDeployment, now: number = Date.now()) => d.status === "pending" && secondsUntil(d.revertDeadline, now) === 0;

/** Seconds until a deadline, never negative; null when there is none. */
export function secondsUntil(deadline: string | null | undefined, now: number): number | null {
  if (!deadline) return null;
  const at = new Date(deadline).getTime();
  return Number.isNaN(at) ? null : Math.max(0, Math.ceil((at - now) / 1000));
}

/** 75 -> "1:15" */
export function clock(seconds: number): string {
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}

/** Is this request the signed-in account's own? Compared by name as the server writes it (a request filed with a token reads "name (API: token)"). */
export function isOwnRequest(request: Pick<ApprovalRequest, "requested_by_name">, username: string | undefined): boolean {
  if (!username) return false;
  return request.requested_by_name === username || request.requested_by_name.startsWith(`${username} (`);
}
