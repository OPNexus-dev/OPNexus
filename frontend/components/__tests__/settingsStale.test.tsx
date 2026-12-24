import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// N14 / N15 (1.47 stale-state audit): "Run now" of the backups waits for unsaved changes; the rule lifecycle form keeps its unsaved state when a sibling form saves.
const m = vi.hoisted(() => ({ getBackupSettings: vi.fn(), runBackupsNow: vi.fn(), getGovernance: vi.fn(), saveRuleLifecycleSettings: vi.fn() }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  locale: "en-GB", language: "en", errorMessage: (e: unknown) => `err:${(e as Error).message}`,
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(["settings.write"]), readOnly: false }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { BackupSettingsSection } from "@/components/BackupSettingsSection";
import { RuleLifecycleSettingsSection } from "@/components/RuleLifecycleSettingsSection";
import { announceVersion } from "@/lib/versionSync";

const backup = () => ({
  scheduled_enabled: true, interval_hours: 24, keep_count: 30, offsite_enabled: false, last_run_at: null, last_offsite_ok_at: null, last_offsite_error: null,
  s3_endpoint: null, s3_region: "us-east-1", s3_bucket: null, s3_prefix: "opnexus", s3_access_key: null, s3_path_style: true, s3_secret_set: false, passphrase_set: false, version: "v1",
});
const governance = (version: string) => ({
  operators_may_deploy: true, require_deploy_comment: false, rule_lifecycle_enabled: true, rule_review_interval_days: 180, rule_review_warn_days: 14, rule_expiry_warn_days: 7, version,
});

beforeEach(() => { Object.values(m).forEach((f) => f.mockReset()); });

describe("backups: Run now", () => {
  it("is locked while there are unsaved changes (it would throw them away), and free again when nothing is changed", async () => {
    m.getBackupSettings.mockResolvedValue(backup());
    render(<BackupSettingsSection />);
    const run = await screen.findByRole("button", { name: "backupSettings.runNow" });
    await waitFor(() => expect(run).toBeEnabled());
    expect(screen.queryByTestId("backup-run-hint")).toBeNull();
    fireEvent.change(screen.getAllByRole("spinbutton")[0], { target: { value: "50" } });
    expect(run).toBeDisabled();
    expect(screen.getByTestId("backup-run-hint")).toHaveTextContent("backupSettings.runNowDirty");
    fireEvent.change(screen.getAllByRole("spinbutton")[0], { target: { value: "30" } });
    expect(run).toBeEnabled();
  });
});

describe("rule lifecycle: a sibling form saving the same governance object", () => {
  it("keeps the unsaved edit dirty (Save stays active) and sends the adopted version", async () => {
    m.getGovernance.mockResolvedValue(governance("v1"));
    m.saveRuleLifecycleSettings.mockResolvedValue(governance("v3"));
    render(<RuleLifecycleSettingsSection />);
    const interval = await screen.findByLabelText("ruleLifecycle.settings.interval");
    fireEvent.change(interval, { target: { value: "90" } });
    const save = screen.getByRole("button", { name: "common.save" });
    expect(save).toBeEnabled();
    act(() => announceVersion("governance", "v1", "v2"));
    expect(save).toBeEnabled();
    expect((interval as HTMLInputElement).value).toBe("90");
    fireEvent.click(save);
    await waitFor(() => expect(m.saveRuleLifecycleSettings).toHaveBeenCalledTimes(1));
    expect(m.saveRuleLifecycleSettings.mock.calls[0][0]).toMatchObject({ rule_review_interval_days: 90, expected_version: "v2" });
  });
});
