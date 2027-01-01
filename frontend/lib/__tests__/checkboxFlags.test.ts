// RV12: every checkbox of the app is accounted for. A checkbox that stands for a SWITCH of an object (rule enabled, log, NAT "not", account disabled...) reaches the change
// tables of the review dialogs as the firewall's own 0/1; lib/reviewValue.ts turns that into Yes/No by field name. This test walks the source for all `checked={...}`
// and fails for a new checkbox nobody has classified, so a new switch cannot slip through to a review dialog as "1"/"0".
//   flag    - the field is a switch of a rolled-out payload: its wire name is in FLAG_FIELDS (key `file::expr` -> wire name)
//   network - a checkbox of the generic network dialog: any field of the kind table with type "check" (NETWORK_FLAG_FIELDS)
//   form    - a switch of an object that no review table shows as a field of its own (it changes WHAT the payload holds, or is shown by a view of its own: IDS booleans, rollout plans)
//   setting - a switch of a settings page that saves at once (no review table)
//   ui      - a selection, an acknowledgement or a filter: never a change
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { FLAG_FIELDS, NETWORK_FLAG_FIELDS, isFlagField } from "@/lib/reviewValue";
import { KIND_FIELDS } from "@/lib/networkKinds";

const k = (file: string, ...exprs: string[]) => exprs.map((e) => `${file}::${e}`);

/** key -> wire name in the change tables */
const FLAG: Record<string, string> = {
  "app/aliases/page.tsx::form.enabled": "enabled",
  "app/ipsec/page.tsx::form.enabled": "enabled",
  "app/openvpn/page.tsx::form.enabled": "enabled",
  "app/wireguard/page.tsx::form.enabled": "enabled",
  "app/policy-hierarchy/page.tsx::ruleForm.enabled": "enabled",
  "app/rules/page.tsx::form.enabled": "enabled",
  "app/rules/page.tsx::!!form.log": "log",
  "components/AcmeAccountForm.tsx::form.enabled": "enabled",
  "components/AcmeCertificateForm.tsx::form.enabled": "enabled",
  "components/MaintenanceWindowEditor.tsx::form.enabled": "enabled",
  "components/NptPanel.tsx::form.enabled": "enabled",
  "components/NptPanel.tsx::form.log": "log",
  "components/OneToOnePanel.tsx::form.destination_not": "destination_not",
  "components/OneToOnePanel.tsx::form.enabled": "enabled",
  "components/OneToOnePanel.tsx::form.log": "log",
  "components/OneToOnePanel.tsx::form.source_not": "source_not",
  "components/OutboundNatPanel.tsx::form.destination_not": "destination_not",
  "components/OutboundNatPanel.tsx::form.enabled": "enabled",
  "components/OutboundNatPanel.tsx::form.source_not": "source_not",
  "components/PortForwardPanel.tsx::form.enabled": "disabled",       // the firewall's own field is the opposite: "disabled"
  "components/accounts/AccountForm.tsx::form.disabled": "disabled",
  "components/ids/ProfileForm.tsx::value.enabled": "enabled",
  "components/reports/ScheduleDialog.tsx::value.enabled": "enabled",
};
const NETWORK = k("components/NetworkChangeModal.tsx", 'values[f.name] === "1"');
const FORM = [
  ...k("app/openvpn/page.tsx", "form.tls_key_enabled"), ...k("app/wireguard/page.tsx", "form.peer_psk_enabled"),
  ...k("components/AcmeCertificateForm.tsx", "form.auto_renewal", "form.ocsp"), ...k("components/BlueprintSchemaEditor.tsx", "n.required"), ...k("components/CategoryPicker.tsx", "managed"),
  ...k("components/HostMaintenance.tsx", "schedule.autoVerify", "schedule.handover"),
  ...k("components/RolloutPlanEditor.tsx", "!!form.gate_checks[c]", "autoStartPossible && form.auto_start", "wave.carp_handover", "wave.require_approval"),
  ...k("components/accounts/AccountForm.tsx", "form.admin_group", "form.memberships_managed", "form.ssh_keys_managed"),
  ...k("components/ids/DownloadPlan.tsx", "managed", "schedule.enabled !== false"),
  ...k("components/guarded-change/Profiles.tsx", "!!p.dns_tcp"),
  ...k("components/ids/ProfileForm.tsx", "!!logging.log_payload", "!!logging.syslog", "!!logging.syslog_eve", "p.enabled", "r.bypass", "r.enabled", "value.promisc"),
];
const SETTING = [
  ...k("app/hosts/page.tsx", "enabled"), ...k("app/overlay/page.tsx", "enabled"), ...k("components/settings/NotificationSettingsForm.tsx", "emailEnabled", "value as boolean", "webhookEnabled"), ...k("components/settings/LogIngestSection.tsx", "enabled"), ...k("components/GovernanceSwitches.tsx", "checked"),
  ...k("components/ApprovalSettingsSection.tsx", "selfApproval"), ...k("components/AuditExportSection.tsx", "syslogEnabled", "webhookEnabled"),
  ...k("components/BackupSettingsSection.tsx", "offsite", "pathStyle", "scheduled"), ...k("components/GitExportSection.tsx", "enabled"), ...k("components/GuiAccessSection.tsx", "enabled"),
  ...k("components/NotificationChannelsSection.tsx", "enabled"), ...k("components/OidcSection.tsx", "enabled"),
  ...k("components/OpnexusUpdateSection.tsx", "enabled"), ...k("components/ProxySettingsSection.tsx", "form.redirect"), ...k("components/RuleLifecyclePanel.tsx", "draft.autoDisable"), ...k("components/RuleLifecycleSettingsSection.tsx", "enabled"),
  ...k("components/SystemSettingsSection.tsx", 'value === "true"'), ...k("components/TlsPinControl.tsx", "value.insecure"),
];
const UI = [
  ...k("app/accounts/fleet/page.tsx", "onlyAttention"), ...k("app/analysis/page.tsx", "form.egress"), ...k("app/audit/report/page.tsx", "refused"), ...k("app/config/page.tsx", "prune"),
  ...k("app/hosts/new/page.tsx", "createAnyway"), ...k("app/hostsystem/fleet/page.tsx", "onlyDifferences"), ...k("app/network/dhcp/migration/page.tsx", "onlyAttention"), ...k("app/network/[tab]/page.tsx", "hide"),
  ...k("app/rollouts/page.tsx", "ack"), ...k("app/rules/page.tsx", "allPageSelected"), ...k("components/settings/NotificationSettingsForm.tsx", "clearSmtpPassword", "clearWebhookSecret"), ...k("app/updates/page.tsx", "ack"),
  ...k("components/ApprovalDecisionDialog.tsx", "networkAck"), ...k("components/AuditExportSection.tsx", "clearSecret"), ...k("components/CarpSwitchControl.tsx", "ack"), ...k("components/HaDialogs.tsx", "localOnly"),
  ...k("app/blocklist/new/page.tsx", "accepted"),
  ...k("components/HostMaintenance.tsx", "ack", "schedule.ack"), ...k("components/LiveRulesDrift.tsx", "onlyDrift", "showSystem"), ...k("components/ManagementGuardHint.tsx", "acknowledged"),
  ...k("components/NetworkChangeModal.tsx", "acknowledged", "duplicateAck"), ...k("components/NotificationChannelsSection.tsx", "clearSecret"), ...k("components/RuleAnalysisCard.tsx", "all"), ...k("components/RuleCleanup.tsx", "checked"),
  ...k("components/TlsPinControl.tsx", "confirmed"), ...k("components/TwoFactorSection.tsx", "saved"), ...k("components/accounts/AccountForm.tsx", "acceptKeyLoss"),
  ...k("components/accounts/FwRolloutPanel.tsx", "included"), ...k("components/accounts/SecretRevealDialog.tsx", "saved"), ...k("components/baselines/BaselineFixDialog.tsx", "acknowledged"),
  ...k("components/ids/ProfileForm.tsx", "checked"), ...k("components/network/DhcpKeaHaSetup.tsx", "ackUnverified"), ...k("components/network/HaSyncNow.tsx", "acknowledged"), ...k("components/network/KeaLeaseForget.tsx", "acknowledged"),
  ...k("components/network/MigrationBatchCard.tsx", "choice.reservations && !report.details_hidden", "choice.subnet", "enableKea"), ...k("components/network/NetworkBatchModal.tsx", "acknowledged"),
  ...k("components/plugins/FleetJobDialog.tsx", "pauseAfterWave"), ...k("components/guarded-change/ChangeTab.tsx", "mgmtAck"), ...k("components/guarded-change/GuardedDeploy.tsx", "autoKeep"), ...k("components/guarded-change/OperationsTab.tsx", "onlyHost"), ...k("components/ui/DataTable.tsx", "allSelected", "checked"),
];
/** A choice from a list or a radio: never a field of a change. */
const CHOICE = /\.includes\(|\.has\(|[^!]===|\?\.includes/;

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    return e.isDirectory() ? (e.name === "__tests__" || e.name === "node_modules" ? [] : sources(p)) : e.name.endsWith(".tsx") ? [p] : [];
  });
}
function checkboxes(): string[] {
  const found: string[] = [];
  for (const file of [...sources("app"), ...sources("components")]) {
    const text = readFileSync(file, "utf8");
    for (const m of text.matchAll(/checked=\{((?:[^{}]|\{[^{}]*\})*)\}/g)) found.push(`${file}::${m[1].trim()}`);
  }
  return found;
}

describe("every checkbox is classified (RV12)", () => {
  const classified = new Set([...Object.keys(FLAG), ...NETWORK, ...FORM, ...SETTING, ...UI]);
  const all = checkboxes();

  it("finds the checkboxes", () => {
    expect(all.length).toBeGreaterThan(150);
  });

  it("has no checkbox that nobody has classified: a new switch needs an entry above (and a name in FLAG_FIELDS if the review shows it)", () => {
    const missing = all.filter((key) => !classified.has(key) && !CHOICE.test(key.slice(key.indexOf("::") + 2)));
    expect(missing).toEqual([]);
  });

  it("has no entry for a checkbox that is gone", () => {
    const present = new Set(all);
    expect([...classified].filter((key) => !present.has(key))).toEqual([]);
  });

  it("every switch of a payload has a wire name the review tables know", () => {
    for (const [key, wire] of Object.entries(FLAG)) expect(isFlagField(wire), `${key} -> ${wire}`).toBe(true);
    expect([...FLAG_FIELDS].sort()).toEqual(expect.arrayContaining(["enabled", "disabled", "log", "source_not", "destination_not"]));
  });

  it("every checkbox field of the network dialogs is a known switch there", () => {
    const checks = Object.values(KIND_FIELDS).flatMap((fields) => fields.filter((f) => f.type === "check").map((f) => f.name));
    expect(checks.length).toBeGreaterThan(50);
    for (const name of checks) expect(NETWORK_FLAG_FIELDS.has(name), name).toBe(true);
  });
});
