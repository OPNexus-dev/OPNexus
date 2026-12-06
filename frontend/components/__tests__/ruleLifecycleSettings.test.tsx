import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import axe from "axe-core";
import { beforeEach, describe, expect, it, vi } from "vitest";

// R22-4: Settings > Access > Rule lifecycle: the switch (off by default), the three numbers, the version check (R23) and the way the rest of the page learns about it.
const m = vi.hoisted(() => ({ getGovernance: vi.fn(), saveRuleLifecycleSettings: vi.fn() }));
const held = vi.hoisted(() => ({ set: new Set<string>() }));
const shown: string[] = [];
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {},
  errorMessage: (e: unknown) => `err:${(e as { code?: string }).code ?? (e as Error).message}`,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/usePermissions", () => ({ useCan: (p: string) => held.set.has(p), useHolds: (p: string) => held.set.has(p), forgetPermissions: () => {} }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (message: string) => shown.push(message) }) }));

import type { GovernanceSettings } from "@/lib/api";
import { LIFECYCLE_RANGES, RuleLifecycleSettingsSection } from "@/components/RuleLifecycleSettingsSection";
import { forgetRuleLifecycle, useRuleLifecycle } from "@/lib/ruleLifecycle";
import { announceVersion } from "@/lib/versionSync";

const gov = (over: Partial<GovernanceSettings> = {}): GovernanceSettings => ({
  operators_may_deploy: true, require_deploy_comment: false, cleanup_max_rules: 10, cleanup_delete_min_days: 7, cleanup_management_sources: [], cleanup_management_sources_configured: false,
  cleanup_management_ports: [], cleanup_management_ports_configured: false, rule_lifecycle_enabled: false, rule_review_interval_days: 365, rule_review_warn_days: 14,
  rule_expiry_warn_days: 7, version: "v1", ...over,
});
const err = (status: number, code: string, params: Record<string, string> = {}) => Object.assign(new Error(code), { status, code, params });
const box = () => screen.getByRole("checkbox", { name: "ruleLifecycle.settings.enable" }) as HTMLInputElement;
const save = () => screen.getByRole("button", { name: "common.save" });
const num = (key: string) => screen.getByLabelText(new RegExp(`^ruleLifecycle\\.settings\\.${key}$`)) as HTMLInputElement;

function Probe() {
  const cfg = useRuleLifecycle();
  return <p data-testid="probe">{cfg ? `on ${cfg.reviewIntervalDays}/${cfg.reviewWarnDays}/${cfg.expiryWarnDays}` : "off"}</p>;
}

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  held.set = new Set(["settings.write"]);
  shown.length = 0;
  forgetRuleLifecycle();
  m.getGovernance.mockResolvedValue(gov());
});

describe("the section", () => {
  it("is for whoever may write settings; nobody else sees it", async () => {
    held.set = new Set(["settings.view"]);
    const { container } = render(<RuleLifecycleSettingsSection />);
    await new Promise((r) => setTimeout(r, 30));
    expect(container).toBeEmptyDOMElement();
  });
  it("a server that does not know the lifecycle (404) shows no section either", async () => {
    m.getGovernance.mockRejectedValue(err(404, "NOT_FOUND"));
    const { container } = render(<RuleLifecycleSettingsSection />);
    await waitFor(() => expect(m.getGovernance).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 30));
    expect(container).toBeEmptyDOMElement();
  });
  it("is off by default: the switch is unchecked, the numbers are not asked for, Save is grey", async () => {
    render(<RuleLifecycleSettingsSection />);
    await waitFor(() => expect(box()).toBeInTheDocument());
    expect(box().checked).toBe(false);
    expect(screen.queryByLabelText(/^ruleLifecycle\.settings\.interval$/)).toBeNull();
    expect(save()).toBeDisabled();
  });
  it("on: the three numbers with their ranges", async () => {
    m.getGovernance.mockResolvedValue(gov({ rule_lifecycle_enabled: true, rule_review_interval_days: 180, rule_review_warn_days: 30, rule_expiry_warn_days: 3 }));
    render(<RuleLifecycleSettingsSection />);
    await waitFor(() => expect(box().checked).toBe(true));
    expect(num("interval").value).toBe("180");
    expect(num("reviewWarn").value).toBe("30");
    expect(num("expiryWarn").value).toBe("3");
    expect(num("interval")).toHaveAttribute("min", String(LIFECYCLE_RANGES.interval.min));
    expect(num("interval")).toHaveAttribute("max", String(LIFECYCLE_RANGES.interval.max));
    expect(save()).toBeDisabled();
  });
});

describe("accessibility", () => {
  it("has no axe violations, on and off", async () => {
    for (const enabled of [false, true]) {
      m.getGovernance.mockResolvedValue(gov({ rule_lifecycle_enabled: enabled }));
      const { container, unmount } = render(<RuleLifecycleSettingsSection />);
      await waitFor(() => expect(box().checked).toBe(enabled));
      const result = await axe.run(container, { rules: { "color-contrast": { enabled: false }, region: { enabled: false } } });
      expect(result.violations.map((v) => v.id)).toEqual([]);
      unmount();
    }
  });
});

describe("saving", () => {
  it("sends the switch and the numbers with the version the form was loaded with, then tells the rest of the page", async () => {
    m.saveRuleLifecycleSettings.mockResolvedValue(gov({ rule_lifecycle_enabled: true, rule_review_interval_days: 90, version: "v2" }));
    render(<><RuleLifecycleSettingsSection /><Probe /></>);
    await waitFor(() => expect(box()).toBeInTheDocument());
    expect(screen.getByTestId("probe")).toHaveTextContent("off");
    fireEvent.click(box());
    expect(save()).toBeEnabled();
    fireEvent.change(num("interval"), { target: { value: "90" } });
    fireEvent.click(save());
    await waitFor(() => expect(m.saveRuleLifecycleSettings).toHaveBeenCalledTimes(1));
    expect(m.saveRuleLifecycleSettings).toHaveBeenCalledWith({ rule_lifecycle_enabled: true, rule_review_interval_days: 90, rule_review_warn_days: 14, rule_expiry_warn_days: 7, expected_version: "v1" });
    await waitFor(() => expect(screen.getByTestId("probe")).toHaveTextContent("on 90/14/7"));      // without a reload of the page
    expect(shown).toContain("ruleLifecycle.settings.saved");
    expect(save()).toBeDisabled();                                                                 // clean again
  });
  it("switching off is sent as such and the page hears it", async () => {
    m.getGovernance.mockResolvedValue(gov({ rule_lifecycle_enabled: true }));
    m.saveRuleLifecycleSettings.mockResolvedValue(gov({ rule_lifecycle_enabled: false, version: "v2" }));
    render(<><RuleLifecycleSettingsSection /><Probe /></>);
    await waitFor(() => expect(box().checked).toBe(true));
    await waitFor(() => expect(screen.getByTestId("probe")).toHaveTextContent(/^on/));
    fireEvent.click(box());
    fireEvent.click(save());
    await waitFor(() => expect(m.saveRuleLifecycleSettings.mock.calls[0]?.[0]).toMatchObject({ rule_lifecycle_enabled: false }));
    await waitFor(() => expect(screen.getByTestId("probe")).toHaveTextContent("off"));
  });
  it("refuses numbers outside the ranges before asking the server", async () => {
    m.getGovernance.mockResolvedValue(gov({ rule_lifecycle_enabled: true }));
    render(<RuleLifecycleSettingsSection />);
    await waitFor(() => expect(num("interval")).toBeInTheDocument());
    for (const [key, bad, good] of [["interval", "29", "30"], ["interval", "1096", "1095"], ["reviewWarn", "91", "90"], ["reviewWarn", "-1", "0"], ["expiryWarn", "31", "30"], ["expiryWarn", "", "7"], ["expiryWarn", "2.5", "2"]] as const) {
      fireEvent.change(num(key), { target: { value: bad } });
      expect(save()).toBeDisabled();
      expect(num(key)).toHaveAttribute("aria-invalid", "true");
      fireEvent.change(num(key), { target: { value: good } });
      expect(num(key)).toHaveAttribute("aria-invalid", "false");
      fireEvent.change(num(key), { target: { value: key === "interval" ? "365" : key === "reviewWarn" ? "14" : "7" } });
    }
    expect(m.saveRuleLifecycleSettings).not.toHaveBeenCalled();
  });
  it("somebody else saved the settings first: who and when, what was typed stays, 'reload' fetches again", async () => {
    m.saveRuleLifecycleSettings.mockRejectedValue(err(409, "EDIT_CONFLICT_BY", { by: "anna", at: "2026-12-05T08:00:00Z" }));
    render(<RuleLifecycleSettingsSection />);
    await waitFor(() => expect(box()).toBeInTheDocument());
    fireEvent.click(box());
    fireEvent.click(save());
    const notice = await screen.findByTestId("edit-conflict");
    expect(notice).toHaveTextContent("anna");
    expect(box().checked).toBe(true);
    m.getGovernance.mockResolvedValue(gov({ rule_lifecycle_enabled: false, rule_review_interval_days: 200, version: "v9" }));
    fireEvent.click(screen.getByRole("button", { name: "editConflict.reload" }));
    await waitFor(() => expect(screen.queryByTestId("edit-conflict")).toBeNull());
    expect(box().checked).toBe(false);
  });
  it("another error is shown as it is", async () => {
    m.saveRuleLifecycleSettings.mockRejectedValue(err(422, "RULE_LIFECYCLE_SETTING_INVALID"));
    render(<RuleLifecycleSettingsSection />);
    await waitFor(() => expect(box()).toBeInTheDocument());
    fireEvent.click(box());
    fireEvent.click(save());
    expect(await screen.findByText("err:RULE_LIFECYCLE_SETTING_INVALID")).toBeInTheDocument();
    expect(screen.queryByTestId("edit-conflict")).toBeNull();
  });
  it("follows the version of the other forms that write the same settings (duty switches, cleanup lists)", async () => {
    m.saveRuleLifecycleSettings.mockResolvedValue(gov({ version: "v3" }));
    render(<RuleLifecycleSettingsSection />);
    await waitFor(() => expect(box()).toBeInTheDocument());
    act(() => announceVersion("governance", "v1", "v2"));      // another section saved: its answer carries the new version
    fireEvent.click(box());
    fireEvent.click(save());
    await waitFor(() => expect(m.saveRuleLifecycleSettings).toHaveBeenCalled());
    expect(m.saveRuleLifecycleSettings.mock.calls[0][0].expected_version).toBe("v2");
  });
  it("announces its own save to the others", async () => {
    const heard: string[] = [];
    const { useVersionSync } = await import("@/lib/versionSync");
    function Sibling() { useVersionSync("governance", "v1", (v) => heard.push(v)); return null; }
    m.saveRuleLifecycleSettings.mockResolvedValue(gov({ rule_lifecycle_enabled: true, version: "v2" }));
    render(<><RuleLifecycleSettingsSection /><Sibling /></>);
    await waitFor(() => expect(box()).toBeInTheDocument());
    fireEvent.click(box());
    fireEvent.click(save());
    await waitFor(() => expect(heard).toEqual(["v2"]));
  });
});
