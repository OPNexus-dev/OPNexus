import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV19 N3: the badge "changed" only for a value that differs from the built-in one; a value that was saved but equals its default is not "changed".
const m = vi.hoisted(() => ({ systemSettings: vi.fn() }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
const lang = vi.hoisted(() => ({ t: (key: string) => key, locale: "en-GB", language: "en", errorMessage: (e: unknown) => `err:${(e as Error).message}` }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(), readOnly: false }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { SystemSettingsSection } from "@/components/SystemSettingsSection";

const item = (key: string, value: unknown, def: unknown, source: "default" | "ui", kind = "int") => ({ key, group: "operation", kind, unit: "", min: 1, max: 9999, value, default: def, source, env: null });

beforeEach(() => m.systemSettings.mockReset());

describe("the badge 'changed' in Settings > Operation", () => {
  it("shows for a value that differs from its default, not for one that equals it or was never set", async () => {
    m.systemSettings.mockResolvedValue({ version: "v", settings: [
      item("confirm_window_seconds", 180, 180, "ui"),            // saved, but the same as the built-in value
      item("session_timeout_minutes", 30, 60, "ui"),            // really changed
      item("login_attempts", 5, 5, "default"),
    ] });
    render(<SystemSettingsSection groups={["operation"]} />);
    await screen.findAllByRole("spinbutton");
    expect(screen.getAllByText("settings.system.changed")).toHaveLength(1);
    // the reset button goes with the badge: only the changed value has one
    expect(screen.getAllByRole("button", { name: /settings.system.reset/ })).toHaveLength(1);
  });
});
