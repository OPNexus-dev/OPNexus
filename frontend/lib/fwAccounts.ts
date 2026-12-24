// Firewall accounts and groups (1.47, B-2a): the types of the API answers and the small pure helpers the pages share.
// "Firewall accounts" are the users and groups ON the OPNsense firewalls (not the accounts of OPNexus under /users). The NAME is the identity across
// firewalls. No secret is ever part of any of these types: a password, an OTP seed or the text of an API key is neither read nor sent; the answers carry
// only facts (password_state, otp_state, a key's last six characters).

export type FwWorkflowState = "attention" | "pending" | "cleanup" | "unassigned" | "disabled" | "draft" | "drift" | "synced" | "removing";
export type FwDeploymentStatus = "success" | "error" | "pending" | "reverted" | "revert_failed" | string;
export type PasswordState = "unknown" | "scrambled" | "set" | "reset_required" | "none";
export type OtpState = "unknown" | "set" | "none";
export type FwKind = "account" | "group";

export interface FwDeployment {
  host_id: string;
  host_name: string;
  status: FwDeploymentStatus;
  message: string | null;
  revert_deadline: string | null;
  /** The fields somebody changed by hand on the firewall after the rollout, as the last reading found them (`["absent"]`: gone). The same answer as the comparison page. */
  drift_fields?: string[];
  drift_checked_at?: string | null;
}

export interface FwAccountDeployment extends FwDeployment {
  password_state: PasswordState;
  password_set_at: string | null;
  password_set_by: string | null;
  otp_state: OtpState;
  otp_set_at: string | null;
  ensure: string;
}

export interface FwSshKey { type: string; fingerprint: string; comment: string }

export interface FwWorkflowCounts { targets: number; active_targets: number; changes: number; pending: number; errors: number; retained: number; drift?: number }

/** What the person edits of an account (the body of POST and PUT without `expected_updated_at`). */
export interface FwAccountInput {
  username: string;
  full_name: string;
  email: string;
  comment: string;
  disabled: boolean;
  expires: string | null;
  shell: string;
  privileges: string[];
  admin_group: boolean;
  memberships_managed: boolean;
  ssh_keys_managed: boolean;
  /** Public key lines. Never a private key: the server refuses one with ACCOUNTS_SSH_PRIVATE_KEY_REJECTED and does not keep it. */
  ssh_keys: string[];
  group_ids: string[];
  ensure: "present" | "absent";
  target_host_ids: string[];
  target_group_ids: string[];
}

export interface FwAccount extends Omit<FwAccountInput, "ssh_keys"> {
  id: string;
  /** Facts about the keys (type, fingerprint, comment): the key lines themselves are not part of the answer. */
  ssh_keys: FwSshKey[];
  needs_review: boolean;
  adopted_from_host_id: string | null;
  created_at: string;
  updated_at: string;
  effective_host_ids: string[];
  workflow_state: FwWorkflowState;
  workflow_counts: FwWorkflowCounts;
  deployments: FwAccountDeployment[];
}

export interface FwGroupInput {
  name: string;
  description: string;
  privileges: string[];
  source_networks: string[];
  target_host_ids: string[];
  target_group_ids: string[];
}

export interface FwGroup extends FwGroupInput {
  id: string;
  ensure: string;
  needs_review: boolean;
  adopted_from_host_id: string | null;
  created_at: string;
  updated_at: string;
  effective_host_ids: string[];
  member_count: number;
  workflow_state: FwWorkflowState;
  workflow_counts: FwWorkflowCounts;
  deployments: FwDeployment[];
}

export type FwObject = FwAccount | FwGroup;

export interface FwFinding { code: string; params?: Record<string, unknown> }

export type FwPreviewAction = "create" | "update" | "remove" | "unchanged" | "later" | "disabled" | "retained" | "none";
export interface FwPreviewHost {
  host_id: string;
  host_name: string;
  action: FwPreviewAction;
  status: string | null;
  message: string | null;
  can_remove: boolean;
  can_retry_rollback: boolean;
  /** Changed by hand since the rollout (the rollout puts it back). */
  drift?: string[];
}
export interface FwPreview { token: string; hosts: FwPreviewHost[]; warnings: FwFinding[]; wave: string[] | null; can_deploy: boolean }

export interface FwChange {
  field: string; before: unknown; after: unknown; kind?: string;
  /** For the `priv` field: right id -> readable name (the catalogue of that firewall); for `group_memberships`: group id -> group name; an id that is not in it is shown as it is. */
  names?: Record<string, string>;
}

type Translate = (key: string, params?: Record<string, string | number>) => string;

/** The rights of a `priv` value (the comma separated text OPNexus sends or the list a firewall answers with) as their readable names; an unknown right stays as its id. */
export function rightsText(value: unknown, names?: Record<string, string>): string {
  const ids = typeof value === "string" ? value.split(",").map((x) => x.trim()).filter(Boolean) : Array.isArray(value) ? value.map(String) : [];
  return ids.map((id) => names?.[id] ?? id).join(", ");
}

/** The name of a changed field of a firewall account or group as the reader knows it ("Comment"); a field without a text (or a phrase that is not an identifier) stays as it is. */
export function fwFieldLabel(t: Translate, field: string): string {
  if (!/^[a-z][a-z_]*$/.test(field)) return field;
  const key = `accounts.field.${field}`;
  const text = t(key);
  return text !== key ? text : field;
}

/** One value of the changes table of an account or group: nothing as a dash, the rights by name, a key count as a number, a flag as yes/no, everything else as text. */
export function fwChangeValue(t: Translate, change: FwChange, which: "before" | "after"): string {
  const value = change[which];
  if (value == null || value === "") return "—";
  if (change.field === "disabled") return t(value === "1" || value === true ? "accounts.rollout.yes" : "accounts.rollout.no");
  // A count is a number; anything else that arrives in its place (a masked value) is shown as it is, never as "NaN keys".
  if (change.kind === "count") return Number.isFinite(Number(value)) ? t("accounts.rollout.keyCount", { count: Number(value) }) : String(value);
  // The groups of an account arrive as the ids of the firewall; the server names them (`names`), an id it does not know stays as it is (RV39).
  if (change.field === "priv" || change.field === "group_memberships") return rightsText(value, change.names) || "—";
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}
export interface FwAccessAfter {
  management_account: string | null;
  management_ok: boolean;
  administrators: string[];
  administrators_before: string[];
  lost: string[];
}
export interface FwHostCheck {
  host_id: string;
  host_name: string;
  status: "ok" | "blocked" | "unavailable";
  blocks: FwFinding[];
  risks: FwFinding[];
  warnings: FwFinding[];
  changes: FwChange[];
  access_after: FwAccessAfter | null;
  exists_on_host: boolean;
  takes_over: boolean;
  /** The fields changed by hand since OPNexus rolled it out, as this reading found them. */
  drift?: string[];
}
export interface FwTargetCheck { hosts: FwHostCheck[] }

export interface FwRevision<S> { id: string; created_at: string; note: string; snapshot: S }
export type FwAccountSnapshot = FwAccountInput;
export type FwGroupSnapshot = FwGroupInput & { ensure?: string; source_networks: string[] | string };

export interface FwDeployBody { preview_token: string; host_ids?: string[]; acknowledged_risks?: string[]; comment?: string }
export interface FwRemoveBody { preview_token: string; acknowledged_risks?: string[] }

export interface FwApiKey { ref: string; key_hint: string; created: string | number | null; descr: string; is_management: boolean }
export interface FwApiKeys { keys: FwApiKey[]; readable: boolean }

export type FleetHostStatus = "ok" | "forbidden" | "unsupported" | "unreadable" | "too_large";
export interface FleetHost { id: string; name: string; status: FleetHostStatus; accounts: number; management_account: string | null; ha_sync_role: string | null }
export interface FleetCell {
  disabled: boolean;
  full_access: boolean;
  ssh_keys: number;
  expired: boolean;
  system: boolean;
  password_present: boolean | null;
  otp_present: boolean | null;
  api_key_count: number | null;
  deviates: boolean | null;
  via_ha_sync: boolean;
}
export interface FleetAccount {
  name: string; central_id: string | null; hosts: Record<string, FleetCell>;
  /** Firewalls OPNexus rolled this account out to where it is gone now (removed by hand). */
  missing_on?: string[];
}
export interface FwFleet { hosts: FleetHost[]; accounts: FleetAccount[]; truncated: boolean }

export type AdoptReason = "system_account" | "system_group" | "management_account" | "name_invalid" | "malformed";
export interface UnmanagedUser { uuid: string; name: string; disabled: boolean; reasons: string[]; adoptable: boolean; full_access: boolean; ssh_keys: number; central_id: string | null }
export interface UnmanagedGroup { uuid: string; name: string; reasons: string[]; adoptable: boolean; members: number; central_id: string | null }
export interface Unmanaged { users: UnmanagedUser[]; groups: UnmanagedGroup[] }
export interface FwAdoptAllResult {
  adopted: { kind: string; id: string; linked: boolean }[];
  skipped: { kind: string; uuid: string; reasons: string[] }[];
}

export type Authority = "limited" | "administrative" | "unrestricted";
export interface FwPrivilege { id: string; name: string; authority: Authority | string }

export const ACCOUNT_ROUTE_KEYS = ["fw_accounts.deploy", "fw_accounts.remove", "fw_accounts.scramble", "fw_accounts.otp_remove", "fw_accounts.key_revoke"] as const;
export const GROUP_ROUTE_KEYS = ["fw_groups.deploy", "fw_groups.remove"] as const;

/** The code the server answers with when a rollout needs the risks confirmed one by one. */
export const RISKS_NOT_ACKNOWLEDGED = "ACCOUNTS_RISKS_NOT_ACKNOWLEDGED";
export const SSH_PRIVATE_KEY_REJECTED = "ACCOUNTS_SSH_PRIVATE_KEY_REJECTED";

/** Name rule of OPNsense for users and groups; the server checks again. */
export const NAME_PATTERN = /^[A-Za-z0-9._-]{1,32}$/;
export const SHELL_PATTERN = /^\/[A-Za-z0-9._/-]{1,62}$/;

/** The risk codes a refused call lists in its params (`risks`), or an empty list. */
export function risksOf(error: unknown): string[] {
  const params = (error as { params?: Record<string, unknown> } | null)?.params;
  const risks = params?.risks;
  return Array.isArray(risks) ? risks.filter((r): r is string => typeof r === "string") : [];
}

/** Is this the answer to a call that must first have its risks confirmed? */
export function isRisksNotAcknowledged(error: unknown): boolean {
  return (error as { code?: unknown } | null)?.code === RISKS_NOT_ACKNOWLEDGED;
}

/** The blocks a refusal of the target check carries (`ACCOUNTS_BLOCKED`: `params.findings` = `[{code, params}]`); empty for any other answer. */
export function blocksOf(error: unknown): FwFinding[] {
  const e = error as { code?: unknown; params?: { findings?: unknown } } | null;
  if (!e || e.code !== "ACCOUNTS_BLOCKED" || !Array.isArray(e.params?.findings)) return [];
  return e.params.findings.filter((f): f is FwFinding => !!f && typeof (f as FwFinding).code === "string");
}

/** The parameters of a finding as `t()` takes them: lists joined, everything else as text or number. */
export function findingParams(finding: FwFinding): Record<string, string | number> {
  const out: Record<string, string | number> = {};
  for (const [key, value] of Object.entries(finding.params ?? {})) {
    if (Array.isArray(value)) out[key] = value.join(", ");
    else if (typeof value === "number" || typeof value === "string") out[key] = value;
    else if (typeof value === "boolean") out[key] = value ? 1 : 0;
    else if (value != null) out[key] = String(value);
  }
  return out;
}

/** i18n key of a finding of the target check: `network.blocks|risks|warnings.<code>` (shared with the other central objects). */
export function findingKey(kind: "blocks" | "risks" | "warnings", code: string): string {
  return `network.${kind}.${code}`;
}

/** The fingerprint as shown: the algorithm prefix stays, long fingerprints are shortened in the middle. */
export function shortFingerprint(fingerprint: string): string {
  return fingerprint.length > 28 ? `${fingerprint.slice(0, 18)}…${fingerprint.slice(-8)}` : fingerprint;
}

/** A short summary of the rights: how many, and whether the account is in the administrators group. */
export function rightsCount(account: Pick<FwAccount, "privileges">): number {
  return account.privileges.length;
}

/** The firewalls an object is rolled out to that are still waiting for a confirmation. */
export function pendingOf<T extends FwDeployment>(deployments: readonly T[]): T[] {
  return deployments.filter((d) => d.status === "pending");
}

/** Seconds until a deadline (never negative). */
export function secondsUntil(deadline: string | null | undefined, now: number): number {
  if (!deadline) return 0;
  const at = new Date(deadline).getTime();
  return Number.isNaN(at) ? 0 : Math.max(0, Math.round((at - now) / 1000));
}

/** Source networks of a group as the form shows them (one per line, or comma separated in an older snapshot). */
export function networksText(value: string[] | string | undefined): string {
  if (Array.isArray(value)) return value.join("\n");
  return (value ?? "").split(",").map((n) => n.trim()).filter(Boolean).join("\n");
}

/** The text of the networks box as a list: separated by new lines, commas or spaces, no empty entries, no duplicates. */
export function parseNetworks(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).map((n) => n.trim()).filter(Boolean))];
}

/** The key lines of the box: one per line, no empty lines. */
export function parseKeyLines(text: string): string[] {
  return text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
}

/** The tone of the status chip of one firewall. */
export function statusTone(status: FwDeploymentStatus): "success" | "warning" | "danger" | "neutral" {
  switch (status) {
    case "success": return "success";
    case "pending": return "warning";
    case "error":
    case "revert_failed": return "danger";
    default: return "neutral";
  }
}

export const STATE_TONE: Record<FwWorkflowState, "success" | "warning" | "danger" | "neutral" | "info"> = {
  attention: "danger", pending: "warning", cleanup: "warning", unassigned: "neutral", disabled: "neutral", draft: "info", drift: "warning", synced: "success", removing: "warning",
};

/** Does the wave (the chosen firewalls) cover every actionable target? Then no `host_ids` are sent: the rollout goes to all of them. */
export function waveBody(selected: readonly string[], allActionable: readonly string[]): string[] | undefined {
  if (selected.length === allActionable.length && allActionable.every((id) => selected.includes(id))) return undefined;
  return [...selected];
}

/** One firewall's own accounts as it has them now (GET /hosts/{id}/accounts/live): reduced, never with a password, a hash, a key or a seed. */
export interface LiveFwUser { uuid: string; name: string; disabled?: boolean; scope?: string; expires?: string; descr?: string; email?: string; shell?: string; priv?: string; ssh_keys: number; full_access: boolean; management: boolean }
export interface LiveFwGroup { uuid: string; name: string; scope?: string; description?: string; priv?: string; source_networks?: string; members: number }
export interface LiveFwAccounts { users: LiveFwUser[]; groups: LiveFwGroup[]; management_account: string | null; api_keys_readable: boolean }

/** Does this row of the fleet matrix deserve a look: it deviates from the central object, has full access, or is not managed by OPNexus at all. */
export function needsAttention(account: FleetAccount): boolean {
  return account.central_id === null || (account.missing_on?.length ?? 0) > 0 || Object.values(account.hosts).some((c) => c.deviates === true || c.full_access);
}

/** Sort order of the fleet matrix: deviating accounts first, then unmanaged ones, then full access, then the rest. */
export function deviationRank(account: FleetAccount): number {
  const cells = Object.values(account.hosts);
  if (cells.some((c) => c.deviates === true) || (account.missing_on?.length ?? 0) > 0) return 0;
  if (account.central_id === null) return 1;
  return cells.some((c) => c.full_access) ? 2 : 3;
}
