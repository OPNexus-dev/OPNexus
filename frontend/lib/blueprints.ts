// Blueprints (R20, docs/DESIGN-BLUEPRINT.md): shapes of the API and the pure rules of the pages (what is required, when the run may start,
// how long the confirmation window still lasts). No React here, so every rule can be tested on its own.
//
// ASSUMPTIONS about the parts of the API that were not built when this was written (docs/DESIGN-BLUEPRINT.md section 14):
//  * GET/POST /api/blueprint-runs and GET /api/blueprint-runs/{id} answer with ``BlueprintRun`` (the model of blueprint_runs plus ``items``);
//    the list is newest first and has no filter (the page filters on ``status``).
//  * start / advance / confirm / verify / abort answer with the run as it is after the call (``BlueprintRun``).
//  * ``confirm_deadline`` (ISO time of the earliest end of a confirmation window) and ``firewall_reachable`` are optional on the run: while the run
//    waits for the confirmation, a server that does not send the deadline gets it computed from the first push of the section and the
//    window length of the settings.
//  * ``POST /api/blueprint-runs/{id}/preview`` answers as built by services/blueprint_preview.py (``BlueprintPreview``).
//  * A run item's ``reason`` is ``{code, params}`` like the verdict reasons of the preview; codes the page does not know are shown generically.
import type { HostVariable, ManagementRisk, RuleManagementCheck } from "@/lib/api";

// ── the blueprint itself (routers/blueprints.py, schemas/blueprint.py) ─────────────────────────────────────────────────

export type AnnotationKind = "network" | "address" | "port" | "text" | "interface";
export const ANNOTATION_KINDS: AnnotationKind[] = ["network", "address", "port", "text"];
export const MAX_PROBES = 10;

export interface BlueprintAnnotation {
  label: string;
  help: string;
  kind: AnnotationKind | null;
  /** Placeholder text of the field, never a value. */
  example: string;
  required: boolean;
}

export interface BlueprintProbe { type: "ping" | "tcp"; target: string; port: number | null }

export interface BlueprintOptions { probes: BlueprintProbe[]; reference_host_id: string | null }

export interface Blueprint {
  id: string;
  name: string;
  description: string;
  group_ids: string[];
  groups: { id: string; name: string }[];
  hierarchy_group_id: string | null;
  hierarchy_group_name: string | null;
  annotations: Record<string, Partial<BlueprintAnnotation>>;
  options: Partial<BlueprintOptions>;
  created_by: string;
  created_at: string;
  updated_at: string;
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version: string;
}

export interface BlueprintWrite {
  name: string;
  description: string;
  group_ids: string[];
  hierarchy_group_id: string | null;
  annotations: Record<string, BlueprintAnnotation>;
  options: BlueprintOptions;
  expected_version?: string;
}

export interface SchemaVariable {
  name: string;
  role: boolean;
  label: string;
  help: string;
  kind: AnnotationKind | null;
  example: string;
  required: boolean;
  annotated: boolean;
  used_by: { kind: string; id: string; label: string }[];
}

export interface BlueprintSchema {
  blueprint_id: string;
  objects: Record<string, number> & { total: number };
  variables: SchemaVariable[];
  unused_annotations: string[];
  version: string;
}

// ── the run and its preview ────────────────────────────────────────────────────────────────────────────────────────

export type RunStatus = "draft" | "ready" | "running" | "awaiting_confirm" | "verifying" | "succeeded" | "cancelled" | "failed";
export const OPEN_RUN_STATUSES: RunStatus[] = ["draft", "ready", "running", "awaiting_confirm", "verifying"];

export type ItemStatus = "queued" | "pushed" | "confirmed" | "linked" | "skipped" | "failed" | "reverted";
export type ItemAction = "create" | "link" | "unchanged" | "not_applicable" | "manual";

export interface Reason { code: string; params?: Record<string, unknown> }

export interface RunItem {
  id: string;
  stage: number;
  position: number;
  kind: string;
  object_id: string;
  object_label: string;
  action: ItemAction;
  status: ItemStatus;
  reason: Reason | null;
  chunk: number | null;
  pushed_at: string | null;
  finished_at: string | null;
}

export interface BlueprintRun {
  id: string;
  blueprint_id: string | null;
  blueprint_name: string;
  host_id: string | null;
  host_name: string;
  status: RunStatus;
  stage: number;
  chunk: number;
  preview_token: string | null;
  detail: Reason | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  started_by: string | null;
  items?: RunItem[];
  confirm_deadline?: string | null;
  firewall_reachable?: boolean | null;
}

export type Verdict =
  | "create" | "link" | "conflict" | "not_applicable" | "missing_variable" | "draft_not_deployed" | "busy" | "alias_missing"
  | "outbound_mode" | "interface_differs" | "manual";
export const BLOCKING_VERDICTS: Verdict[] = ["conflict", "missing_variable", "busy", "alias_missing", "outbound_mode", "interface_differs"];
export const SKIPPED_VERDICTS: Verdict[] = ["not_applicable", "draft_not_deployed", "manual"];

export interface PreviewItem {
  kind: string;
  id: string;
  label: string;
  stage: number | null;
  position: number;
  verdict: Verdict;
  reason: Reason | null;
  changes: { field: string; before: unknown; after: unknown }[];
  live_uuid: string | null;
  placement: string | null;
}

export interface PreviewBlocker { code: string; params?: Record<string, string> }

export interface PreviewPrecondition { id: string; status: "ok" | "blocked"; detail: Record<string, unknown> }

export interface PreviewManagement {
  risk: ManagementRisk;
  status: string;
  findings: RuleManagementCheck["hosts"][number]["findings"];
  opnexus_address_known: boolean | null;
  /** The rules the way into the firewall stands on today (the anti-lockout rule, an access rule made by hand). */
  carrying: { uuid: string; description: string; automatic: boolean; who: string[]; interfaces: string[] }[];
  /** Rules of the set-up that something already on the firewall makes pointless (a hint, never a blocker). */
  effects: { kind: string; confidence: string; object: { kind: string; id: string; label: string }; by: { uuid: string; description: string; automatic: boolean }; suggest: string[] }[];
}

export interface BlueprintPreview {
  run_id: string;
  blueprint: { id: string; name: string };
  host: { id: string; name: string };
  token: string;
  can_start: boolean;
  host_skipped: boolean;
  preconditions: PreviewPrecondition[];
  blockers: PreviewBlocker[];
  hints: Reason[];
  counters: { create: number; link: number; skipped: number; conflicts: number; blockers: number };
  objects: Record<string, number>;
  items: PreviewItem[];
  order: { source: string | null; reference_host_id: string | null; reference_host_name: string | null; differs: string[] };
  management: PreviewManagement;
}

export interface StartRunBody {
  preview_token: string;
  acknowledge_management_risk: boolean;
  confirm_name: string;
  comment: string;
}

/** The object kinds in the order the preview lists them (VPN last: it is only shown). */
export const KIND_ORDER = ["rule", "policy_hierarchy_rule", "alias", "port_forward", "one_to_one", "outbound_nat", "ipsec_tunnel", "openvpn_instance", "wireguard_tunnel"];

/** The reasons the pages have a text for (blueprints.item.<code>); anything else is shown with a generic text. */
export const KNOWN_REASONS = [
  "alias_missing", "ambiguous", "busy", "differs", "draft_not_deployed", "exists_live", "interface_differs", "no_objects", "order_by_age",
  "order_differs", "outbound_mode", "reference_host_dead", "reference_host_unreadable", "role_missing", "role_not_assigned", "system_alias",
  "variable_missing", "list_conflict", "vpn_manual", "object_changed", "window_expired", "push_failed", "not_new", "already_there", "aborted",
];
export const reasonKnown = (code: string | undefined | null): boolean => !!code && KNOWN_REASONS.includes(code);

/** Parameters of a reason as text for the translation (lists joined, everything else as string). */
export function reasonParams(params: Record<string, unknown> | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(params ?? {})) out[key] = Array.isArray(value) ? value.join(", ") : value === null || value === undefined ? "" : String(value);
  return out;
}

// ── which step does a run belong to ────────────────────────────────────────────────────────────────────────────────

export const RUN_STEPS = ["firewall", "blueprint", "values", "preview", "rollout", "done"] as const;
export type RunStep = (typeof RUN_STEPS)[number];

/** The step a run stands at when the page is opened (the page derives it from the status: every step can be resumed). */
export function stepOfStatus(status: RunStatus | null): number {
  switch (status) {
    case null: return 0;
    case "draft": return 2;
    case "ready": return 3;
    case "running": case "awaiting_confirm": case "verifying": case "cancelled": case "failed": return 4;
    case "succeeded": return 5;
  }
}

/** Steps up to the preview can be left and entered again (they only change the database); from the roll-out on there is only "cancel". */
export const lastEditableStep = 3;
export const canStepBack = (status: RunStatus | null) => status === null || status === "draft" || status === "ready";

// ── values form ────────────────────────────────────────────────────────────────────────────────────────────────────

export interface ValueField {
  name: string;
  role: boolean;
  label: string;
  help: string;
  kind: AnnotationKind | null;
  /** Placeholder text only. */
  example: string;
  /** An ordinary variable is always needed; a role only if the blueprint says so. */
  required: boolean;
  usedBy: string[];
}

export function fieldsFromSchema(schema: BlueprintSchema | null): ValueField[] {
  return (schema?.variables ?? []).map((v) => ({
    name: v.name, role: v.role, label: v.label || v.name, help: v.help, kind: v.kind, example: v.example,
    required: v.role ? v.required : true, usedBy: [...new Set(v.used_by.map((u) => u.label))],
  }));
}

/** What the form starts with: the values the host already has for these names, nothing else. An example is never a value. */
export function initialValues(fields: ValueField[], existing: HostVariable[]): Record<string, string> {
  const saved = Object.fromEntries(existing.map((v) => [v.name, v.value ?? ""]));
  return Object.fromEntries(fields.map((f) => [f.name, saved[f.name] ?? ""]));
}

/** The names a person still has to fill in before the preview can be asked for. An optional role may stay empty ("not on this firewall"). */
export function missingRequired(fields: ValueField[], values: Record<string, string>): string[] {
  return fields.filter((f) => f.required && !(values[f.name] ?? "").trim()).map((f) => f.name);
}

/** The whole set of values to save: what the host has for other names stays; the names of the form take what is typed (empty = no value). */
export function variablePayload(existing: HostVariable[], fields: ValueField[], values: Record<string, string>): Record<string, string> {
  const own = new Set(fields.map((f) => f.name));
  const payload: Record<string, string> = {};
  for (const v of existing) if (!own.has(v.name) && (v.value ?? "").trim()) payload[v.name] = (v.value ?? "").trim();
  for (const f of fields) {
    const value = (values[f.name] ?? "").trim();
    if (value) payload[f.name] = value;
  }
  return payload;
}

// ── starting the run ───────────────────────────────────────────────────────────────────────────────────────────────

/** The name has to be typed exactly (the way into a new firewall is often only the console): same spelling, nothing else. */
export const nameMatches = (typed: string, hostName: string): boolean => hostName !== "" && typed.trim() === hostName;

export interface GuardInput { required: boolean; acknowledged: boolean }

/**
 * May the run be started? Only from a preview the server said can start; a sure finding of the management check (``required``) needs the tick
 * AND the typed name. The server checks the same again.
 */
export function canStartRun(preview: BlueprintPreview | null, guard: GuardInput, typedName: string, hostName: string): boolean {
  if (!preview || !preview.can_start || !preview.token) return false;
  if (!guard.required) return true;
  return guard.acknowledged && nameMatches(typedName, hostName);
}

export function startBody(preview: BlueprintPreview, guard: GuardInput, typedName: string, comment: string): StartRunBody {
  return {
    preview_token: preview.token,
    acknowledge_management_risk: guard.required && guard.acknowledged,
    confirm_name: guard.required ? typedName.trim() : "",
    comment: comment.trim(),
  };
}

/** The blockers to list on top of the preview: the server's blockers, then every object whose verdict stops the set-up (once per object). */
export function previewBlockers(preview: BlueprintPreview): { blockers: PreviewBlocker[]; items: PreviewItem[] } {
  const blocked = preview.items.filter((i) => (BLOCKING_VERDICTS as string[]).includes(i.verdict) && i.verdict !== "missing_variable");
  return { blockers: preview.blockers, items: blocked };
}

/** The check function of the management hint for a preview: the answer is already there, nothing is asked again. */
export function managementAsCheck(preview: BlueprintPreview): RuleManagementCheck {
  const m = preview.management;
  const status: "ok" | "unavailable" = m.status === "unavailable" ? "unavailable" : "ok";
  return {
    risk: m.risk,
    hosts: [{ host_id: preview.host.id, host_name: preview.host.name, status, risk: m.risk, opnexus_address_known: m.opnexus_address_known, findings: m.findings }],
  };
}

// ── roll-out: stages, window, countdown ────────────────────────────────────────────────────────────────────────────

export const STAGES = [1, 2, 3, 4] as const;

export function itemsByStage(items: RunItem[] | undefined): Map<number, RunItem[]> {
  const map = new Map<number, RunItem[]>();
  for (const item of [...(items ?? [])].sort((a, b) => a.stage - b.stage || a.position - b.position)) {
    map.set(item.stage, [...(map.get(item.stage) ?? []), item]);
  }
  return map;
}

export function progressOf(items: RunItem[] | undefined): { done: number; total: number } {
  const planned = (items ?? []).filter((i) => i.action === "create" || i.action === "link");
  const done = planned.filter((i) => i.status === "confirmed" || i.status === "linked").length;
  return { done, total: planned.length };
}

/** Seconds until the earliest confirmation window ends; null when nothing waits for a confirmation. Never negative. */
export function secondsLeft(run: Pick<BlueprintRun, "confirm_deadline" | "items">, windowSeconds: number | undefined, now: number): number | null {
  let end: number | null = null;
  if (run.confirm_deadline) {
    const parsed = Date.parse(run.confirm_deadline);
    if (!Number.isNaN(parsed)) end = parsed;
  } else if (windowSeconds && windowSeconds > 0) {
    const pushes = (run.items ?? []).filter((i) => i.status === "pushed" && i.pushed_at).map((i) => Date.parse(i.pushed_at as string)).filter((n) => !Number.isNaN(n));
    if (pushes.length) end = Math.min(...pushes) + windowSeconds * 1000;
  }
  return end === null ? null : Math.max(0, Math.ceil((end - now) / 1000));
}

/** The countdown is announced to screen readers only at these marks, never every second. */
export const ANNOUNCE_AT = [60, 30];
export function announceMark(previous: number | null, current: number | null): number | null {
  if (previous === null || current === null) return null;
  for (const mark of ANNOUNCE_AT) if (previous > mark && current <= mark) return mark;
  return null;
}

export function formatCountdown(seconds: number): string {
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

/** Which single main button a state shows ("one primary button per state"). */
export type MainAction = "start" | "advance" | "confirm" | "verify" | "none";
export function mainAction(status: RunStatus): MainAction {
  switch (status) {
    case "ready": return "start";
    case "running": return "advance";
    case "awaiting_confirm": return "confirm";
    case "verifying": return "verify";
    default: return "none";
  }
}

export const isOpenRun = (run: Pick<BlueprintRun, "status">) => (OPEN_RUN_STATUSES as string[]).includes(run.status);

// ── annotations in the editor ──────────────────────────────────────────────────────────────────────────────────────

export const emptyAnnotation = (): BlueprintAnnotation => ({ label: "", help: "", kind: null, example: "", required: false });

export function normalizeAnnotation(raw: Partial<BlueprintAnnotation> | undefined): BlueprintAnnotation {
  return { label: raw?.label ?? "", help: raw?.help ?? "", kind: raw?.kind ?? null, example: raw?.example ?? "", required: !!raw?.required };
}

/** Annotations to save: a name without any note is not stored (a name used by an object shows up with its own name anyway). */
export function annotationsToSave(notes: Record<string, BlueprintAnnotation>): Record<string, BlueprintAnnotation> {
  const out: Record<string, BlueprintAnnotation> = {};
  for (const [name, n] of Object.entries(notes)) {
    if (n.label.trim() || n.help.trim() || n.kind || n.example.trim() || n.required) out[name] = { ...n, label: n.label.trim(), help: n.help.trim(), example: n.example.trim() };
  }
  return out;
}
