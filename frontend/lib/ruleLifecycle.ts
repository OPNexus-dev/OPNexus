"use client";

import { useEffect, useState } from "react";
import { api, ExpiryState, GovernanceSettings, LifecycleFilter, RuleLifecycle } from "@/lib/api";
import { forgetMayRead, mayRead } from "@/lib/mayRead";
import type { BadgeTone } from "@/components/ui/Badge";

// Rule lifecycle (R22-4): everything the interface needs to decide what to show, kept apart from the components so it can be tested on its own.
// The server decides again on every request; nothing here is a security check.

/** What the settings say (Settings > Access > Rule lifecycle). `null` from `useRuleLifecycle` means: switched off (or not known yet). */
export interface LifecycleConfig {
  reviewIntervalDays: number;
  reviewWarnDays: number;
  expiryWarnDays: number;
}

export const DEFAULT_CONFIG: LifecycleConfig = { reviewIntervalDays: 365, reviewWarnDays: 14, expiryWarnDays: 7 };

/** The configuration of a governance answer, or null while the feature is off (a server that does not know it sends no switch at all). */
export function configOf(governance: Partial<GovernanceSettings> | null | undefined): LifecycleConfig | null {
  if (!governance || governance.rule_lifecycle_enabled !== true) return null;
  return {
    reviewIntervalDays: governance.rule_review_interval_days ?? DEFAULT_CONFIG.reviewIntervalDays,
    reviewWarnDays: governance.rule_review_warn_days ?? DEFAULT_CONFIG.reviewWarnDays,
    expiryWarnDays: governance.rule_expiry_warn_days ?? DEFAULT_CONFIG.expiryWarnDays,
  };
}

// ---------------------------------------------------------------------------------------------------------------------------------
// The switch, shared by every component of the page: one request, asked again after a minute, after the settings changed, after a sign-in.

const MAX_AGE_MS = 60_000;
let cache: { at: number; promise: Promise<LifecycleConfig | null> } | null = null;
const listeners = new Set<() => void>();

function load(): Promise<LifecycleConfig | null> {
  if (cache && Date.now() - cache.at < MAX_AGE_MS) return cache.promise;
  const promise = Promise.resolve()
    .then(async () => ((await mayRead("governance.read")) ? api.getGovernance() : null))
    .then((g) => configOf(g))
    .catch(() => {
      cache = null;
      return null;
    });
  cache = { at: Date.now(), promise };
  return promise;
}

/** Everybody who shows something about the lifecycle asks again (after the switch was changed in the settings, after signing in or out). */
export function forgetRuleLifecycle(): void {
  forgetMayRead();
  cache = null;
  for (const listener of listeners) listener();
}

/** The settings section tells what it just saved, so the rest of the page does not wait for the next poll. */
export function announceRuleLifecycle(governance: GovernanceSettings): void {
  cache = { at: Date.now(), promise: Promise.resolve(configOf(governance)) };
  for (const listener of listeners) listener();
}

/** The lifecycle settings while the feature is ON; `null` while it is off, not known yet, or cannot be read. Off shows nothing at all. */
export function useRuleLifecycle(): LifecycleConfig | null {
  const [config, setConfig] = useState<LifecycleConfig | null>(null);
  useEffect(() => {
    let active = true;
    const ask = () => { load().then((c) => { if (active) setConfig(c); }); };
    ask();
    listeners.add(ask);
    return () => { active = false; listeners.delete(ask); };
  }, []);
  return config;
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Dates. Review dates are plain dates (UTC, like the server's "today"); the expiry is an instant, edited in the browser's local time.

const DAY_MS = 86_400_000;

/** `YYYY-MM-DD` of today in UTC: the day "today" means to the server when it decides what is due. */
export function utcToday(now: Date = new Date()): string {
  return now.toISOString().slice(0, 10);
}

export type ReviewState = "none" | "ok" | "due" | "overdue";

/** Same rule as the report on the server: no date = none; before today = overdue; within the warning days = due. */
export function reviewStateOf(reviewOn: string | null | undefined, warnDays: number, now: Date = new Date()): ReviewState {
  if (!reviewOn) return "none";
  const today = utcToday(now);
  if (reviewOn < today) return "overdue";
  const limit = new Date(Date.parse(`${today}T00:00:00Z`) + warnDays * DAY_MS).toISOString().slice(0, 10);
  return reviewOn <= limit ? "due" : "ok";
}

/** The expiry lies ahead within the warning days / has passed. */
export function expiryFlags(expiresAt: string | null | undefined, warnDays: number, now: Date = new Date()): { expiring: boolean; expired: boolean } {
  if (!expiresAt) return { expiring: false, expired: false };
  const at = Date.parse(expiresAt);
  if (Number.isNaN(at)) return { expiring: false, expired: false };
  const t = now.getTime();
  return { expiring: t < at && at <= t + warnDays * DAY_MS, expired: at <= t };
}

const PROBLEM: ReadonlySet<ExpiryState> = new Set(["skipped", "failed", "missed"]);
const ACTIVE: ReadonlySet<ExpiryState> = new Set(["running", "verifying"]);
export const isProblemState = (state: ExpiryState | undefined) => !!state && PROBLEM.has(state);
export const isActiveState = (state: ExpiryState | undefined) => !!state && ACTIVE.has(state);

/** May "try again" be offered? Only for a skipped or failed AUTOMATIC expiry (the server answers 409 otherwise). */
export function canRetryExpiry(lc: Pick<RuleLifecycle, "expiry_state" | "auto_disable" | "expires_at"> | null | undefined): boolean {
  return !!lc && (lc.expiry_state === "failed" || lc.expiry_state === "skipped") && lc.auto_disable && lc.expires_at !== null;
}

/** The lifecycle filters the list chips and the report know; one function for both so a chip and the report agree on what a rule is. */
export function matchesLifecycleFilter(lc: RuleLifecycle | null | undefined, filter: LifecycleFilter | "", config: LifecycleConfig, now: Date = new Date()): boolean {
  if (!filter || filter === "all") return true;
  if (filter === "no_owner") return !lc?.owner;
  if (!lc) return false;
  const review = reviewStateOf(lc.review_on, config.reviewWarnDays, now);
  const { expiring, expired } = expiryFlags(lc.expires_at, config.expiryWarnDays, now);
  switch (filter) {
    case "review_due": return review === "due" || review === "overdue";
    case "review_overdue": return review === "overdue";
    case "expiring": return expiring;
    case "expired": return expired;
    case "problem": return isProblemState(lc.expiry_state) || (lc.expiry_state === "done" && lc.expiry_detail?.code === "disabled_host");
    default: return false;
  }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Badges of a rule in the list.

export interface LifecycleBadge {
  key: string;
  tone: BadgeTone;
  /** Catalog key under `ruleLifecycle.badge.*` and its parameters. */
  text: string;
  params?: Record<string, string | number>;
  /** Catalog key of the explanation (tooltip), if there is one. */
  tip?: string;
}

/**
 * What the list shows next to a rule: review overdue / due, "expires on ...", an expiry that did not happen. Nothing for a rule without
 * lifecycle data (the server sends `null`), so the list of a switched-off feature is the old list. `fmt` formats an instant / a plain date for display.
 */
export function lifecycleBadges(lc: RuleLifecycle | null | undefined, config: LifecycleConfig | null, fmt: { instant: (iso: string) => string; day: (ymd: string) => string }, now: Date = new Date()): LifecycleBadge[] {
  if (!lc || !config) return [];
  const out: LifecycleBadge[] = [];
  const review = reviewStateOf(lc.review_on, config.reviewWarnDays, now);
  if (review === "overdue") out.push({ key: "review", tone: "danger", text: "overdue", params: { date: fmt.day(lc.review_on ?? "") }, tip: "overdueTip" });
  else if (review === "due") out.push({ key: "review", tone: "warning", text: "due", params: { date: fmt.day(lc.review_on ?? "") }, tip: "dueTip" });
  if (isProblemState(lc.expiry_state)) {
    out.push({ key: "expiry", tone: lc.expiry_state === "skipped" ? "warning" : "danger", text: `expiry.${lc.expiry_state}`, tip: "problemTip" });
  } else if (lc.expires_at) {
    const { expiring, expired } = expiryFlags(lc.expires_at, config.expiryWarnDays, now);
    if (lc.expiry_state === "done") out.push({ key: "expiry", tone: "neutral", text: "expiry.done" });
    else if (isActiveState(lc.expiry_state)) out.push({ key: "expiry", tone: "warning", text: "expiry.running" });
    else if (expired && !lc.auto_disable) out.push({ key: "expiry", tone: "warning", text: "expired", params: { date: fmt.instant(lc.expires_at) } });
    else out.push({ key: "expiry", tone: expiring ? "warning" : "neutral", text: lc.auto_disable ? "expiresOff" : "expires", params: { date: fmt.instant(lc.expires_at) } });
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------------------
// The editor's form <-> what the server stores.

export interface LifecycleDraft {
  owner: string;
  ticket: string;
  /** `YYYY-MM-DD` or "". */
  reviewOn: string;
  /** What a `datetime-local` input holds (browser time zone) or "". */
  expiresLocal: string;
  autoDisable: boolean;
}

export const EMPTY_DRAFT: LifecycleDraft = { owner: "", ticket: "", reviewOn: "", expiresLocal: "", autoDisable: false };

const pad = (n: number) => String(n).padStart(2, "0");

/** An instant as a `datetime-local` value in the browser's time zone (to the minute). */
export function toLocalInput(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** A `datetime-local` value as an ISO instant with an explicit offset (the server refuses a time without one); null for "" or garbage. */
export function fromLocalInput(value: string): string | null {
  if (!value) return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

export function draftOf(lc: RuleLifecycle | null | undefined): LifecycleDraft {
  if (!lc) return { ...EMPTY_DRAFT };
  return { owner: lc.owner ?? "", ticket: lc.ticket ?? "", reviewOn: lc.review_on ?? "", expiresLocal: toLocalInput(lc.expires_at), autoDisable: lc.auto_disable };
}

/** Is there anything worth saving (a new rule that got no lifecycle data is created without the second request)? */
export function draftIsEmpty(draft: LifecycleDraft): boolean {
  return !draft.owner.trim() && !draft.ticket.trim() && !draft.reviewOn && !draft.expiresLocal && !draft.autoDisable;
}

export const draftChanged = (draft: LifecycleDraft, base: LifecycleDraft): boolean => JSON.stringify(trimmed(draft)) !== JSON.stringify(trimmed(base));
const trimmed = (d: LifecycleDraft): LifecycleDraft => ({ ...d, owner: d.owner.trim(), ticket: d.ticket.trim() });

/** The server wants an expiry at least this far ahead when it is set. */
export const EXPIRY_LEAD_MS = 5 * 60_000;
/**
 * Extra room on top of that: a `datetime-local` value is cut to the minute (typed "now + 6 min" is up to 59 s earlier) and the request needs a moment,
 * so a value that only just reaches the 5 minutes passed here and was still refused by the server (V-11).
 */
export const EXPIRY_MARGIN_MS = 60_000;
/** The first expiry the form accepts now (a full minute, as the input can only hold minutes). */
export function earliestExpiry(now: Date = new Date()): Date {
  const t = now.getTime() + EXPIRY_LEAD_MS + EXPIRY_MARGIN_MS;
  return new Date(Math.ceil(t / 60_000) * 60_000);
}

/** Why the draft cannot be saved yet (a catalog key under `ruleLifecycle.invalid.*`), or null. The server checks the same again. */
export function draftProblem(draft: LifecycleDraft, base: LifecycleDraft, now: Date = new Date()): "needsDate" | "expiryPast" | "reviewPast" | "expiryInvalid" | null {
  if (draft.autoDisable && !draft.expiresLocal) return "needsDate";
  if (draft.expiresLocal && draft.expiresLocal !== base.expiresLocal) {
    const iso = fromLocalInput(draft.expiresLocal);
    if (!iso) return "expiryInvalid";
    if (Date.parse(iso) < earliestExpiry(now).getTime()) return "expiryPast";
  }
  // A review date left as it is may be overdue; only a NEW date must not lie in the past.
  if (draft.reviewOn && draft.reviewOn !== base.reviewOn && draft.reviewOn < utcToday(now)) return "reviewPast";
  return null;
}

export interface LifecyclePermissions { write: boolean; deploy: boolean }

/**
 * Saves what the form holds in the two calls the server has for it (owner, ticket and review date need `policy.write`; the expiry
 * needs `policy.deploy`), each with the version mark the previous call returned. `onStep` hears about every call that went through, so a
 * second call that fails does not lose what the first one saved. Returns the last answer (or `base` when nothing needed saving).
 */
export async function saveLifecycleDraft(
  ruleId: string, draft: LifecycleDraft, base: RuleLifecycle | null, can: LifecyclePermissions, onStep: (lc: RuleLifecycle) => void = () => {},
): Promise<RuleLifecycle | null> {
  const before = draftOf(base);
  let current = base;
  const mark = () => current?.updated_at ?? null;
  const owner = draft.owner.trim() || null, ticket = draft.ticket.trim() || null, reviewOn = draft.reviewOn || null;
  if (can.write && (owner !== (before.owner.trim() || null) || ticket !== (before.ticket.trim() || null) || reviewOn !== (before.reviewOn || null))) {
    current = await api.saveRuleLifecycle(ruleId, { owner, ticket, review_on: reviewOn, expected_updated_at: mark() });
    onStep(current);
  }
  if (can.deploy && (draft.expiresLocal !== before.expiresLocal || draft.autoDisable !== before.autoDisable)) {
    const expires = fromLocalInput(draft.expiresLocal);
    current = await api.setRuleExpiry(ruleId, { expires_at: expires, auto_disable: expires !== null && draft.autoDisable, expected_updated_at: mark() });
    onStep(current);
  }
  return current;
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Texts of the expiry job's result.

/** Reasons the job reports (B4.3); anything else is shown with its code. */
export const KNOWN_REASONS = ["already_disabled", "never_deployed", "open_deployment", "draft_differs", "retained_target", "missing_variable", "maintenance", "cleanup", "unreachable", "management_path", "inconsistent",
  "write_failed", "verify_failed", "interrupted", "missed", "disabled_host"] as const;

export function expiryTone(state: ExpiryState): BadgeTone {
  switch (state) {
    case "done": return "success";
    case "failed": case "missed": return "danger";
    case "skipped": case "running": case "verifying": return "warning";
    case "scheduled": return "info";
    default: return "neutral";
  }
}

/** The rule as the editor's form takes it: the lifecycle is written through its own routes only and never travels with the rule's draft. */
export function withoutLifecycle<T extends { lifecycle?: unknown }>(rule: T): Omit<T, "lifecycle"> {
  const copy = { ...rule };
  delete copy.lifecycle;
  return copy;
}

// ---------------------------------------------------------------------------------------------------------------------------------
// "Mark as reviewed" for several rules.

export interface RecertifyOutcome<T> { done: T[]; failed: { item: T; error: unknown }[] }

/**
 * One call per rule, one after the other: every rule goes through the same single-rule route (own check, own audit entry "recertify"). A rule that
 * fails does not stop the others; the outcome lists what happened to each.
 */
export async function runRecertify<T>(items: T[], run: (item: T) => Promise<unknown>): Promise<RecertifyOutcome<T>> {
  const outcome: RecertifyOutcome<T> = { done: [], failed: [] };
  for (const item of items) {
    try { await run(item); outcome.done.push(item); } catch (error) { outcome.failed.push({ item, error }); }
  }
  return outcome;
}
