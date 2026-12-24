import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV9 B5: the refusal of "Back to previous firmware" stays on the panel, but must not reappear inside the unrelated "Run later" dialog.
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
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: ["hosts.read", "maintenance.read", "maintenance.plan", "maintenance.execute"], read_only: false }),
    hostMaintenance: () => Promise.resolve({ state, error: null, operations: [] }),
    listScheduledMaintenance: () => Promise.resolve([]),
    previewMaintenance: () => Promise.reject(new Error("No rollback point available")),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { HostMaintenance } from "@/components/HostMaintenance";
import type { Host } from "@/lib/api";

const host = { id: "h1", name: "fw-a", enabled: true, cluster_name: null, carp_status: null } as unknown as Host;
beforeEach(() => { forgetPermissions(); });

describe("stale error of the maintenance panel (RV9 B5)", () => {
  it("a refusal on the panel is not shown again in the Run later dialog", async () => {
    render(<HostMaintenance host={host} />);
    fireEvent.click(screen.getByRole("button", { name: "Open maintenance" }));
    fireEvent.click(await screen.findByRole("button", { name: "Back to previous firmware" }));
    expect(await screen.findByText("No rollback point available")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Run later…" }));
    const dialog = await screen.findByRole("dialog");
    await waitFor(() => expect(screen.queryByText("No rollback point available")).not.toBeInTheDocument());
    expect(dialog).not.toHaveTextContent("No rollback point available");
  });
});
