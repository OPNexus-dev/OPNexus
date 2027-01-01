import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// P2-08 (1.44 Phase 2): a switch among the settings of Settings > Operation (kind "bool"): shown as a checkbox, saved as true or false (never as text).
const m = vi.hoisted(() => ({ systemSettings: vi.fn(), saveSystemSettings: vi.fn(), sampleStorage: vi.fn() }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
const lang = vi.hoisted(() => ({ t: (key: string) => key, locale: "en-GB", language: "en", errorMessage: (e: unknown) => `err:${(e as Error).message}` }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(), readOnly: false }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { SystemSettingsSection } from "@/components/SystemSettingsSection";

const answer = (enabled: boolean, source: "default" | "ui", percent = 90) => ({
  version: "v1",
  settings: [
    { key: "naming_sampler_enabled", group: "monitoring", kind: "bool", unit: "", min: null, max: null, value: enabled, default: true, source, env: null },
    { key: "dhcp_pool_alarm_percent", group: "monitoring", kind: "int", unit: "percent", min: 50, max: 99, value: percent, default: 90, source: "default", env: null },
  ],
});

beforeEach(() => {
  m.systemSettings.mockReset();
  m.saveSystemSettings.mockReset();
  m.sampleStorage.mockReset().mockResolvedValue(null);   // the monitoring group also says what the samples take
});

describe("a switch among the system settings", () => {
  it("is a checkbox that shows the value, and switching it off saves false", async () => {
    m.systemSettings.mockResolvedValue(answer(true, "default"));
    m.saveSystemSettings.mockResolvedValue(answer(false, "ui"));
    render(<SystemSettingsSection groups={["monitoring"]} />);
    const box = (await screen.findByRole("checkbox", { name: "settings.system.field.naming_sampler_enabled.label" })) as HTMLInputElement;
    expect(box.checked).toBe(true);
    fireEvent.click(box);
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.saveSystemSettings).toHaveBeenCalledTimes(1));
    expect(m.saveSystemSettings).toHaveBeenCalledWith({ naming_sampler_enabled: false }, "v1");
    await waitFor(() => expect((screen.getByRole("checkbox") as HTMLInputElement).checked).toBe(false));
  });

  it("an untouched switch is not sent with a changed number", async () => {
    m.systemSettings.mockResolvedValue(answer(true, "default"));
    m.saveSystemSettings.mockResolvedValue(answer(true, "default", 80));
    render(<SystemSettingsSection groups={["monitoring"]} />);
    const number = await screen.findByRole("spinbutton");
    fireEvent.change(number, { target: { value: "80" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.saveSystemSettings).toHaveBeenCalledWith({ dhcp_pool_alarm_percent: 80 }, "v1"));
  });
});
