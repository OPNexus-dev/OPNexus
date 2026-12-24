import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// U3b UX8: "Enable version check" is part of the form like every other setting: it changes nothing until "Save".
const m = vi.hoisted(() => ({ updateCheck: vi.fn(), updateUpdateCheck: vi.fn(), updaterStatus: vi.fn() }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
const lang = vi.hoisted(() => ({
  t: (key: string) => key, locale: "en-GB", language: "en", errorMessage: (e: unknown) => `err:${(e as Error).message}`,
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, known: true, permissions: new Set<string>(["system.update"]), readOnly: false }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { hasUnsaved, discardUnsaved } from "@/lib/unsavedGuard";
import { OpnexusUpdateSection } from "@/components/OpnexusUpdateSection";

const feed = (enabled: boolean, version = "v1") => ({ enabled, feed_url: "https://updates.example.com/feed.json", managed_by_server: false, version });

beforeEach(() => {
  discardUnsaved();
  Object.values(m).forEach((fn) => fn.mockReset());
  m.updaterStatus.mockResolvedValue({
    available: true, reason: null, mode: "release", current: "1.47.0", latest: null, update_available: false, release_url: null, feed_enabled: true, feed_error: null,
    checked_at: null, can_update: true, major_change: false, job: null, phases: [], log: [], services: {}, rollback_available: false, rollback_loses_data: false, rollback_version: null,
  });
  m.updateCheck.mockResolvedValue(feed(false));
});

describe("Enable version check (U3b UX8)", () => {
  it("changes nothing on the server until Save, and Save is available once the box was changed", async () => {
    m.updateUpdateCheck.mockResolvedValue(feed(true, "v2"));
    render(<OpnexusUpdateSection />);
    const box = await screen.findByRole("checkbox", { name: "settings.update.feedToggle" });
    const save = screen.getByRole("button", { name: "settings.update.feedSave" });
    expect(box).not.toBeChecked();
    expect(save).toBeDisabled();
    fireEvent.click(box);
    expect(box).toBeChecked();
    expect(m.updateUpdateCheck).not.toHaveBeenCalled();
    expect(hasUnsaved()).toBe(true);                                   // leaving the page asks first
    expect(save).toBeEnabled();
    fireEvent.click(save);
    await waitFor(() => expect(m.updateUpdateCheck).toHaveBeenCalledWith({ enabled: true, expected_version: "v1" }));
    await waitFor(() => expect(hasUnsaved()).toBe(false));
    expect(screen.getByRole("button", { name: "settings.update.feedSave" })).toBeDisabled();
  });

  it("saves the box and the address together", async () => {
    m.updateUpdateCheck.mockResolvedValue(feed(true, "v2"));
    render(<OpnexusUpdateSection />);
    fireEvent.click(await screen.findByRole("checkbox", { name: "settings.update.feedToggle" }));
    fireEvent.change(screen.getByDisplayValue("https://updates.example.com/feed.json"), { target: { value: "https://other.example.com/feed.json" } });
    fireEvent.click(screen.getByRole("button", { name: "settings.update.feedSave" }));
    await waitFor(() => expect(m.updateUpdateCheck).toHaveBeenCalledWith({ enabled: true, feed_url: "https://other.example.com/feed.json", expected_version: "v1" }));
  });

  it("is clean again when the box is changed back", async () => {
    render(<OpnexusUpdateSection />);
    const box = await screen.findByRole("checkbox", { name: "settings.update.feedToggle" });
    fireEvent.click(box);
    fireEvent.click(box);
    expect(screen.getByRole("button", { name: "settings.update.feedSave" })).toBeDisabled();
    expect(hasUnsaved()).toBe(false);
  });
});
