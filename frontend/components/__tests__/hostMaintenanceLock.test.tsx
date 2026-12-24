import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV7: a role without the right to plan / run maintenance sees every action of the panel locked WITH the reason (lock icon, the right by the name of the roles page),
// not enabled and refused after the click, and not disabled without a word.
let held: string[];
vi.mock("@/components/LanguageProvider", async () => {
  const { englishLanguage } = await import("@/test/language");
  return { useLanguage: () => englishLanguage() };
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
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }),
    hostMaintenance: () => Promise.resolve({ state, error: null, operations: [] }),
    listScheduledMaintenance: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { HostMaintenance } from "@/components/HostMaintenance";
import type { Host } from "@/lib/api";
import en from "@/lib/i18n/en.json";

const host = { id: "h1", name: "fw-a", enabled: true, cluster_name: null, carp_status: null } as unknown as Host;
const label = (key: "plan" | "execute") => en.accessRoles.perm.maintenance[key];

async function open() {
  render(<HostMaintenance host={host} />);
  screen.getByRole("button", { name: "Open maintenance" }).click();
  await screen.findByRole("button", { name: "Check for updates" });
}
const BUTTONS_OF_PLAN = ["Check for updates", "Review reboot", "Review update", "Review major upgrade", "Back to previous firmware"];

beforeEach(() => { forgetPermissions(); });

describe("HostMaintenance for an account without the right (RV7)", () => {
  it("locks every planning action and Run later with the missing right named", async () => {
    held = ["hosts.read", "maintenance.read"];
    await open();
    await waitFor(() => expect(screen.getAllByRole("group", { name: /Locked\. Missing right/ }).length).toBeGreaterThanOrEqual(6));
    for (const name of BUTTONS_OF_PLAN) expect(screen.getByRole("button", { name })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Run later…" })).toBeDisabled();
    expect(screen.getAllByRole("group", { name: new RegExp(`Missing right: ${label("plan")}`) })).toHaveLength(5);
    expect(screen.getAllByRole("group", { name: new RegExp(`Missing right: ${label("execute")}`) })).toHaveLength(1);
    expect(document.body).not.toHaveTextContent("maintenance.plan");
  });

  it("locks only what is missing: planning allowed, running not", async () => {
    held = ["hosts.read", "maintenance.read", "maintenance.plan"];
    await open();
    await waitFor(() => expect(screen.getAllByRole("group", { name: /Locked\. Missing right/ })).toHaveLength(1));
    for (const name of BUTTONS_OF_PLAN) expect(screen.getByRole("button", { name })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Run later…" })).toBeDisabled();
  });

  it("shows no lock for an account that holds both rights", async () => {
    held = ["hosts.read", "maintenance.read", "maintenance.plan", "maintenance.execute"];
    await open();
    await screen.findByRole("button", { name: "Review reboot" });
    await new Promise((r) => setTimeout(r, 30));
    expect(screen.queryAllByRole("group", { name: /Locked\. Missing right/ })).toHaveLength(0);
    expect(screen.getByRole("button", { name: "Run later…" })).toBeEnabled();
  });
});
