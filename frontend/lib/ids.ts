// IDS/IPS profiles (1.47, B-3): the pure part of the pages (no DOM, no React) so that it can be tested with Vitest.
import { formatDateTime } from "@/lib/format";
import { profileInvalidText } from "@/lib/i18n";
import { flagText } from "@/lib/reviewValue";
import type { DeviceGroup, IdsDeployment, IdsOverrideItem, IdsPolicyItem, IdsProfile, IdsProfileCreate, IdsSchedule, IdsTargetCheck, IdsUserRuleItem, IdsWave } from "@/lib/api";
import type { IdsDownloadPlan } from "@/lib/idsRollout";

export const IDS_SECTIONS = ["general", "rulesets", "policies", "rules", "targets", "history"] as const;
export type IdsSection = (typeof IDS_SECTIONS)[number];

export const POLICY_ACTIONS = ["alert", "drop", "disable"] as const;
export const NEW_ACTIONS = ["alert", "drop", "disable"] as const;
export const USER_ACTIONS = ["alert", "drop", "pass"] as const;
export const OVERRIDE_ACTIONS = ["alert", "drop", "disable"] as const;

export function emptyIdsProfile(): IdsProfileCreate {
  return {
    name: "", description: "", enabled: true, mode: "ids", ips_engine: "netmap", interfaces: [], promisc: false, homenet: [], mpm_algo: "", detect_profile: "", logging: {},
    rulesets: [], policies: [], user_rules: [], overrides: [], probes: [], observe_seconds: 180, target_host_ids: [], target_group_ids: [], schedule: {}, waves: [],
  };
}

/** The editable fields of a stored profile (what the create and edit calls take). */
export function toCreate(profile: IdsProfile | IdsProfileCreate): IdsProfileCreate {
  const empty = emptyIdsProfile();
  const out = { ...empty } as Record<string, unknown>;
  for (const key of Object.keys(empty)) out[key] = (profile as unknown as Record<string, unknown>)[key] ?? (empty as unknown as Record<string, unknown>)[key];
  return out as unknown as IdsProfileCreate;
}

/** One entry per line, blanks and duplicates dropped. */
export function lines(text: string): string[] {
  return Array.from(new Set(text.split(/[\n,]/).map((s) => s.trim()).filter(Boolean)));
}

export function nextKey(items: { key: string }[], prefix: string): string {
  const used = new Set(items.map((i) => i.key));
  for (let n = 1; ; n += 1) if (!used.has(`${prefix}-${n}`)) return `${prefix}-${n}`;
}

export function newPolicy(items: IdsPolicyItem[], rulesets: string[]): IdsPolicyItem {
  return { key: nextKey(items, "policy"), description: "", enabled: true, prio: 1, action: ["alert"], rulesets: rulesets.slice(0, 1), content: [], new_action: "alert" };
}

export function newUserRule(items: IdsUserRuleItem[]): IdsUserRuleItem {
  return { key: nextKey(items, "rule"), description: "", enabled: true, source: "", destination: "", fingerprint: "", action: "alert", bypass: false };
}

export function newOverride(items: IdsOverrideItem[]): IdsOverrideItem {
  const max = items.reduce((m, o) => Math.max(m, o.sid), 0);
  return { sid: max > 0 ? max + 1 : 2000000, action: "drop" };
}

/** The profile drops traffic somewhere (IPS mode, a drop policy, a drop rule or adjustment): the rollout then shows the "new drop" check and the undo limits. */
export function dropsTraffic(p: Pick<IdsProfileCreate, "mode" | "policies" | "user_rules" | "overrides">): boolean {
  return p.mode === "ips" || p.policies.some((x) => x.enabled && (x.action.includes("drop") || x.new_action === "drop")) || p.user_rules.some((x) => x.enabled && x.action === "drop")
    || p.overrides.some((x) => x.action === "drop");
}

/** What the person still has to do before "Roll out" works, from the read-only check of ONE firewall: blocks stop, risks need a tick, an IPS switch needs the name. */
export function rolloutState(check: IdsTargetCheck["hosts"][number] | undefined, ticked: Set<string>, typedName: string, profileName: string) {
  const blocks = check?.blocks ?? [];
  const risks = check?.risks ?? [];
  const needsName = risks.some((r) => r.code === "ids_mode_to_ips");
  const unticked = risks.filter((r) => !ticked.has(r.code)).map((r) => r.code);
  const nameOk = !needsName || typedName.trim() === profileName;
  return { blocked: blocks.length > 0, needsName, nameOk, unticked, ready: !!check && check.status === "ok" && blocks.length === 0 && unticked.length === 0 && nameOk };
}

const CONFIRMABLE = (d: IdsDeployment) => d.status === "pending" && d.observe_state === "passed";

/** Deployments of a profile by what the person can do with them. */
export function deploymentActions(d: IdsDeployment) {
  return {
    canConfirm: CONFIRMABLE(d),
    canRevertNow: d.status === "pending" || (d.status === "error" && !!d.revert_deadline),          // an error that was already taken back automatically has nothing left to take back
    canUndo: d.status === "success" && !d.undone,                                                   // one step back only: a second undo would write the undone state again
    undone: d.status === "success" && !!d.undone,
    canRetryRollback: d.status === "revert_failed",
    canRemove: d.status === "success" || d.status === "reverted" || (d.status === "error" && !d.revert_deadline),   // an error whose deadline is still armed is open: the sweeper still has to bring the firewall back
    observing: d.status === "pending" && d.observe_state !== "passed",
  };
}

export function deploymentTone(d: IdsDeployment): "success" | "warning" | "danger" | "neutral" | "info" {
  if (d.status === "success") return "success";
  if (d.status === "pending") return d.observe_state === "passed" ? "info" : "warning";
  if (d.status === "error" || d.status === "revert_failed") return "danger";
  return "neutral";
}

/** Percent of the observation time that has passed (0 to 100). */
export function observeProgress(d: IdsDeployment): number {
  if (!d.observe_seconds || d.observe_elapsed == null) return 0;
  return Math.max(0, Math.min(100, Math.round((d.observe_elapsed / d.observe_seconds) * 100)));
}

/** Findings of a preview or a check as a text key: previews live under ids.preview, checks under network.blocks|risks|warnings. */
export function findingKey(kind: "preview" | "blocks" | "risks" | "warnings", code: string): string {
  return kind === "preview" ? `ids.preview.${code}` : `network.${kind}.${code}`;
}

// ── download plan and waves of a profile (B-3b) ────────────────────────────────────────────────────────────────────────

type T = (key: string, params?: Record<string, string | number>) => string;

export const MAX_WAVES = 10;
export const OBSERVE_MIN = 60;
export const OBSERVE_MAX = 900;
const TOKEN_PROPERTY = /^[A-Za-z0-9_.-]{1,80}$/;

/** What switching on "manage the update time" starts with (the server's defaults: a stagger of 10 minutes, the canary two hours earlier). */
export function scheduleDefaults(): IdsSchedule {
  return { enabled: true, hour: 3, minute: 0, stagger_minutes: 10, canary_earlier_hours: 2 };
}

/** An empty schedule means the profile leaves the update job of the firewall alone. */
export function scheduleManaged(schedule: IdsSchedule | null | undefined): boolean {
  return !!schedule && Object.keys(schedule).length > 0;
}

export interface ProfileProblem { field: string; reason: "range" | "pattern" | "overlap" | "too_many" | "empty" | "address" | "required" }

const outside = (value: number | undefined, min: number, max: number) => value !== undefined && (!Number.isInteger(value) || value < min || value > max);

const ALIAS_NAME = /^[!$]?[A-Za-z_][A-Za-z0-9_-]{0,63}$/;
const HOST_NAME = /^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const ipv4 = (text: string) => IPV4.test(text) && text.split(".").every((n) => Number(n) <= 255);

/** A plain IP address (v4 or v6) the way the firewall reads it: four numbers 0 to 255, or an IPv6 form with colons (`::` once, an IPv4 tail allowed). */
export function isIpAddress(text: string): boolean {
  if (ipv4(text)) return true;
  if (!text.includes(":") || !/^[0-9A-Fa-f:.]+$/.test(text)) return false;
  let form = text;
  const tail = text.slice(text.lastIndexOf(":") + 1);
  if (tail.includes(".")) {
    if (!ipv4(tail)) return false;
    form = `${text.slice(0, text.lastIndexOf(":") + 1)}0:0`;
  }
  const halves = form.split("::");
  if (halves.length > 2) return false;
  const groups = halves.flatMap((half) => (half === "" ? [] : half.split(":")));
  if (!groups.every((g) => /^[0-9A-Fa-f]{1,4}$/.test(g))) return false;
  return halves.length === 2 ? groups.length < 8 : groups.length === 8;
}

/** An address or a network (`192.0.2.0/24`, `2001:db8::/32`): the prefix must fit the family. */
export function isNetwork(text: string): boolean {
  const [address, prefix, extra] = text.split("/");
  if (extra !== undefined || !isIpAddress(address)) return false;
  if (prefix === undefined) return true;
  if (!/^\d{1,3}$/.test(prefix)) return false;
  return Number(prefix) <= (address.includes(":") ? 128 : 32);
}

/** A source or destination of a user rule: empty (any), `any`, an address or network, a list of them, or the name of an alias. */
export function isRuleAddress(text: string): boolean {
  const value = text.trim();
  if (value === "" || value.toLowerCase() === "any") return true;
  return value.split(/[\s,]+/).filter(Boolean).every((item) => isNetwork(item) || ALIAS_NAME.test(item));
}

/** The address of a watch check: an IP address or a host name. */
export function isProbeTarget(text: string): boolean {
  const value = text.trim();
  return isIpAddress(value) || (HOST_NAME.test(value) && !/^[\d.]+$/.test(value));
}

/** What the server would refuse with IDS_PROFILE_INVALID, found before saving: the update time, the waves, the watch time, the rules and the watch checks. */
export function profileProblems(profile: Pick<IdsProfileCreate, "schedule" | "waves"> & Partial<Pick<IdsProfileCreate, "observe_seconds" | "user_rules" | "probes" | "homenet">>, groups: DeviceGroup[] = []): ProfileProblem[] {
  const out: ProfileProblem[] = [];
  const s = profile.schedule ?? {};
  if (scheduleManaged(s)) {
    // the hour is the one field the server has no default for: an empty box is "not a number from 0 to 23"
    if (s.hour === undefined || s.hour === null || outside(s.hour, 0, 23)) out.push({ field: "schedule.hour", reason: "range" });
    if (outside(s.minute, 0, 59)) out.push({ field: "schedule.minute", reason: "range" });
    if (outside(s.stagger_minutes, 0, 120)) out.push({ field: "schedule.stagger_minutes", reason: "range" });
    if (outside(s.canary_earlier_hours, 0, 12)) out.push({ field: "schedule.canary_earlier_hours", reason: "range" });
    if (s.token_property !== undefined && s.token_property !== "" && !TOKEN_PROPERTY.test(s.token_property)) out.push({ field: "schedule.token_property", reason: "pattern" });
  }
  const waves = profile.waves ?? [];
  if (waves.length > MAX_WAVES) out.push({ field: "waves", reason: "too_many" });
  else if (waveOverlaps(waves, groups).length > 0) out.push({ field: "waves", reason: "overlap" });
  else if (waves.some((w) => waveHostIds(w, groups).length === 0)) out.push({ field: "waves", reason: "empty" });
  if (profile.observe_seconds !== undefined && outside(profile.observe_seconds, OBSERVE_MIN, OBSERVE_MAX)) out.push({ field: "observe_seconds", reason: "range" });
  (profile.user_rules ?? []).forEach((rule, i) => {
    if (!rule.description.trim()) out.push({ field: `user_rules[${i}].description`, reason: "required" });
    if (!isRuleAddress(rule.source)) out.push({ field: `user_rules[${i}].source`, reason: "address" });
    if (!isRuleAddress(rule.destination)) out.push({ field: `user_rules[${i}].destination`, reason: "address" });
  });
  (profile.probes ?? []).forEach((probe, i) => {
    if (!isProbeTarget(probe.target)) out.push({ field: `probes[${i}].target`, reason: probe.target.trim() === "" ? "required" : "address" });
    if (probe.type === "tcp" && (probe.port == null || outside(probe.port, 1, 65535))) out.push({ field: `probes[${i}].port`, reason: "range" });
  });
  (profile.homenet ?? []).forEach((net, i) => { if (!isNetwork(net)) out.push({ field: `homenet[${i}]`, reason: "address" }); });
  return out;
}

/** The firewalls of a wave: the ones named and the members of the groups named, each once. */
export function waveHostIds(wave: Pick<IdsWave, "host_ids" | "group_ids">, groups: DeviceGroup[]): string[] {
  const out = [...wave.host_ids];
  for (const id of wave.group_ids) for (const host of groups.find((g) => g.id === id)?.host_ids ?? []) if (!out.includes(host)) out.push(host);
  return out;
}

/** Firewalls that are in more than one wave (a firewall is written once). */
export function waveOverlaps(waves: IdsWave[], groups: DeviceGroup[]): string[] {
  const seen = new Set<string>();
  const twice = new Set<string>();
  for (const wave of waves) for (const id of waveHostIds(wave, groups)) { if (seen.has(id)) twice.add(id); seen.add(id); }
  return [...twice];
}

export function emptyWave(_waves: IdsWave[], soak = 0): IdsWave {
  return { label: "", host_ids: [], group_ids: [], soak_minutes: soak };
}

/** The same waves with one moved up (-1) or down (+1); at an end nothing moves. */
export function moveWave(waves: IdsWave[], index: number, delta: -1 | 1): IdsWave[] {
  const to = index + delta;
  if (index < 0 || index >= waves.length || to < 0 || to >= waves.length) return waves;
  const out = [...waves];
  [out[index], out[to]] = [out[to], out[index]];
  return out;
}

/** A profile that can drop traffic needs a first wave of exactly one firewall (the server blocks otherwise). Empty waves: the server plans a canary itself. */
export function canaryProblem(waves: IdsWave[], dropping: boolean, groups: DeviceGroup[]): boolean {
  return dropping && waves.length > 0 && waveHostIds(waves[0], groups).length !== 1;
}

/** "04:05": a time of the day with two digits each (the firewall's own clock). */
export function formatClock(hour: number, minute: number): string {
  return `${String(hour).padStart(2, "0")}:${String(minute).padStart(2, "0")}`;
}

/** A size as people read it: B, KB, MB, GB (1024 steps), one decimal below ten, none above. */
export function formatBytes(bytes: number, locale: string): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = Math.max(0, bytes);
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
  const digits = unit === 0 ? 0 : value < 10 ? 1 : 0;
  return `${new Intl.NumberFormat(locale, { maximumFractionDigits: digits }).format(value)} ${units[unit]}`;
}

/** The estimate of one run of the download plan: the size (for all firewalls together) and how many firewalls it is for. */
export function downloadSummary(plan: Pick<IdsDownloadPlan, "rows" | "bytes_per_run">, locale: string): { size: string; count: number } {
  return { size: formatBytes(plan.bytes_per_run, locale), count: plan.rows.length };
}

/** A reason of the check after a write, in words (`ids.observeReason.<code>`); a reason that is not known is shown as it is. */
export function observeReasonText(t: T, code: string): string {
  const key = `ids.observeReason.${code}`;
  const text = t(key);
  return text === key ? code : text;
}

/** The sentence for a change that was taken back, built from the reason and the time (the server's `message` is English). Null when the reason is not known: the page then shows the message. */
export function rolledBackText(t: T, d: Pick<IdsDeployment, "rolled_back_reason" | "rolled_back_at" | "rolled_back_detail">, locale: string): string | null {
  const reason = d.rolled_back_reason;
  if (reason !== "expired" && reason !== "manual" && reason !== "observation_failed" && reason !== "write_failed") return null;
  const time = d.rolled_back_at ? formatDateTime(d.rolled_back_at, locale) : "—";
  if (reason === "observation_failed" && d.rolled_back_detail) return t("ids.rolledBack.observation_failed_detail", { time, reason: observeReasonText(t, d.rolled_back_detail) });
  return t(`ids.rolledBack.${reason}`, { time });
}

// ── the review table: values as a person reads them ────────────────────────────────────────────────────────────────────

type Row = Record<string, unknown>;
const isRow = (v: unknown): v is Row => !!v && typeof v === "object" && !Array.isArray(v);
const word = (t: T, key: string, raw: unknown) => { const text = t(`${key}.${String(raw)}`); return text === `${key}.${String(raw)}` ? String(raw) : text; };

function scheduleText(t: T, s: Row): string {
  const clock = typeof s.hour === "number" && typeof s.minute === "number" ? formatClock(s.hour, s.minute) : "—";
  if (s.enabled === false) return t("ids.value.scheduleOff");
  const extra = [
    typeof s.stagger_minutes === "number" && s.stagger_minutes > 0 ? t("ids.value.stagger", { minutes: s.stagger_minutes }) : "",
    typeof s.canary_earlier_hours === "number" && s.canary_earlier_hours > 0 ? t("ids.value.canary", { hours: s.canary_earlier_hours }) : "",
  ].filter(Boolean);
  return [t("ids.value.scheduleDaily", { time: clock }), ...extra].join(", ");
}

function loggingText(t: T, l: Row): string {
  const parts = Object.keys(l).filter((k) => l[k] !== undefined && l[k] !== null && l[k] !== "").map((k) => {
    const label = t(`ids.field.${k}`);
    const shown = typeof l[k] === "boolean" ? t(l[k] ? "ids.value.on" : "ids.value.off") : String(l[k]);
    return `${label === `ids.field.${k}` ? k : label}: ${shown}`;
  });
  return parts.length ? parts.join("\n") : t("ids.value.notManaged");
}

/** One value of the review table of a roll-out, in words: lists as lines, switches as On/Off, the update time as "Daily at 04:15"; never raw JSON. Empty is "—". */
export function reviewValue(t: T, field: string, value: unknown): string {
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value === "boolean") return t(value ? "ids.value.yes" : "ids.value.no");
  if (typeof value === "number") return String(value);
  if (typeof value === "string") return flagText(t, field, value) ?? (field === "mode" ? word(t, "ids.mode", value) : field === "ips_engine" ? word(t, "ids.value.engine", value) : value);
  if (Array.isArray(value)) {
    if (value.length === 0) return "—";
    return value.map((item) => {
      if (!isRow(item)) return String(item);
      if (field === "user_rules") {
        const name = String(item.description || item.key || "");
        const where = `${item.source ? String(item.source) : t("ids.value.any")} → ${item.destination ? String(item.destination) : t("ids.value.any")}`;
        return `${name}: ${word(t, "ids.action", item.action)} ${where}${item.enabled === false ? ` (${t("ids.value.off")})` : ""}`;
      }
      if (field === "policies") {
        const actions = Array.isArray(item.action) ? item.action.map((a) => word(t, "ids.action", a)).join(" / ") : "";
        return `${String(item.description || item.key || "")}: ${actions} → ${word(t, "ids.action", item.new_action)}${item.enabled === false ? ` (${t("ids.value.off")})` : ""}`;
      }
      if (field === "overrides") return t("ids.value.override", { sid: String(item.sid), action: word(t, "ids.action", item.action) });
      return Object.entries(item).map(([k, v]) => `${k}: ${String(v)}`).join(", ");
    }).join(field === "interfaces" || field === "homenet" || field === "rulesets" ? ", " : "\n");
  }
  if (isRow(value)) {
    if (field === "schedule") return Object.keys(value).length === 0 ? t("ids.value.notManaged") : scheduleText(t, value);
    if (field === "logging") return loggingText(t, value);
    return Object.entries(value).map(([k, v]) => `${k}: ${String(v)}`).join("\n");
  }
  return String(value);
}

/** Fields the profile only writes when it holds a value: left empty, the profile does not manage them and writes nothing (the firewall keeps what it has). */
const UNMANAGED_WHEN_EMPTY = ["logging", "homenet", "mpm_algo", "detect_profile"];
const isEmptyValue = (v: unknown) => v === null || v === undefined || v === "" || (Array.isArray(v) && v.length === 0) || (isRow(v) && Object.keys(v).length === 0);

/** The rows of the review table that really differ once the values are written out (the stored form of "nothing" is `{}` or `[]` or null in turns). A field the profile
 * does not manage (empty on the new side) is no change: "Logging: ... -> Not managed by the profile" would suggest something is written, and nothing is. */
export function visibleChanges<C extends { field: string; before: unknown; after: unknown }>(t: T, changes: C[]): C[] {
  return changes.filter((c) => !(UNMANAGED_WHEN_EMPTY.includes(c.field) && isEmptyValue(c.after)) && reviewValue(t, c.field, c.before) !== reviewValue(t, c.field, c.after));
}

export { profileInvalidText };

/** The text of a problem found in the form before saving (`profileProblems`): where it is and what is wrong. */
export function problemText(t: T, p: ProfileProblem): string {
  const { field, reason } = profileInvalidText(t, p.field, p.reason === "range" ? "out_of_range" : p.reason === "pattern" ? "format" : p.reason);
  return `${field}: ${reason}`;
}
