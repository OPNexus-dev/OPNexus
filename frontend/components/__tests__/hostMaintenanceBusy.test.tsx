import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV10 UX-4: while the preview of "Back to previous firmware" is pending (the answer can take about ten seconds), the button shows a spinner and aria-busy
// instead of just turning pale; the other maintenance buttons stay disabled without claiming to be busy.
vi.mock("@/components/LanguageProvider", async () => {
  const { englishLanguage } = await import("@/test/language");
  return { useLanguage: () => ({ ...englishLanguage(), errorMessage: (_e: unknown, fallback = "common.requestFailed") => (_e instanceof Error && _e.message) || fallback }) };
});
vi.mock("next/link", () => ({ default: ({ href, children }: { href: string; children: React.ReactNode }) => <a href={href}>{children}</a> }));
const state = {
  host_name: "fw-a", base_url: "https://fw-a.test", version: "26.7.10", running: "ready", firmware_status: "none", firmware_message: "", last_check: null,
  reboot_required: false, backup: null, carp_status: null, cluster_name: null, peers: [], notices: [],
  actions: { reboot: [], update: [], major_update: [], firmware_rollback: [] },
};
const pending = vi.hoisted(() => ({ reject: (e: Error) => { void e; } }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: ["hosts.read", "maintenance.read", "maintenance.plan", "maintenance.execute"], read_only: false }),
    hostMaintenance: () => Promise.resolve({ state, error: null, operations: [] }),
    listScheduledMaintenance: () => Promise.resolve([]),
    previewMaintenance: () => new Promise((_resolve, reject) => { pending.reject = reject; }),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { HostMaintenance } from "@/components/HostMaintenance";
import type { Host } from "@/lib/api";

const host = { id: "h1", name: "fw-a", enabled: true, cluster_name: null, carp_status: null } as unknown as Host;
beforeEach(() => { forgetPermissions(); });

describe("busy state of the maintenance preview buttons (RV10)", () => {
  it("shows a spinner and aria-busy on the pressed button while the request is pending, and clears them after the refusal", async () => {
    render(<HostMaintenance host={host} />);
    fireEvent.click(screen.getByRole("button", { name: "Open maintenance" }));
    const rollback = await screen.findByRole("button", { name: "Back to previous firmware" });
    expect(rollback).not.toHaveAttribute("aria-busy");
    fireEvent.click(rollback);
    await waitFor(() => expect(screen.getByRole("button", { name: "Back to previous firmware" })).toHaveAttribute("aria-busy", "true"));
    const busy = screen.getByRole("button", { name: "Back to previous firmware" });
    expect(busy).toBeDisabled();
    expect(busy.querySelector("svg.animate-spin")).not.toBeNull();
    // the other buttons are disabled for the time being, but only the pressed one is "busy"
    const others = screen.getAllByRole("button").filter((b) => b !== busy && b.hasAttribute("aria-busy"));
    expect(others).toHaveLength(0);
    pending.reject(new Error("No rollback point available"));
    expect(await screen.findByText("No rollback point available")).toBeInTheDocument();
    const after = screen.getByRole("button", { name: "Back to previous firmware" });
    expect(after).not.toHaveAttribute("aria-busy");
    expect(after.querySelector("svg.animate-spin")).toBeNull();
    expect(after).not.toBeDisabled();
  });
});
