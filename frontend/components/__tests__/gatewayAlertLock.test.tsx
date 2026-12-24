import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV10 UX-3: the gateway alert switch of the host page is locked with the lock icon and the standard lock text for an account without the right (it was disabled without any reason).
vi.mock("@/components/LanguageProvider", async () => {
  const { englishLanguage } = await import("@/test/language");
  return { useLanguage: () => ({ ...englishLanguage(), errorMessage: (_e: unknown, fallback = "common.requestFailed") => (_e instanceof Error && _e.message) || fallback }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: vi.fn() }) }));
const held = vi.hoisted(() => ({ permissions: ["hosts.read", "hosts.manage"] as string[] }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held.permissions, read_only: false }),
    hostApiRights: () => Promise.resolve({ missing: [] }),
    hostGateways: () => Promise.resolve([{ name: "WAN_GW", address: "192.0.2.1", state: "online", loss: 0, delay: 5, stddev: 1, alert_enabled: true }]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { HostGateways } from "@/components/GatewayStatus";
import type { Host } from "@/lib/api";

const host = { id: "h1", name: "fw-a" } as unknown as Host;
beforeEach(() => { forgetPermissions(); });

describe("gateway alert switch (RV10)", () => {
  it("is locked with the reason for an account without hosts.manage", async () => {
    held.permissions = ["hosts.read"];
    render(<HostGateways host={host} />);
    const toggle = await screen.findByRole("button", { name: "Alert for gateway WAN_GW" });
    await waitFor(() => expect(toggle).toBeDisabled());
    const group = await screen.findByRole("group", { name: /Locked/i });
    expect(group).toContainElement(toggle);
    expect(group.getAttribute("aria-label")).toMatch(/Register, edit and remove firewalls|hosts\.manage/);
    expect(group.getAttribute("aria-label")).toMatch(/Changing the alert for a gateway needs the right/);
    expect(group.querySelector("svg[aria-hidden='true']:not(:first-child), svg.lucide-lock")).not.toBeNull();
  });

  it("is a plain switch for an account with the right", async () => {
    held.permissions = ["hosts.read", "hosts.manage"];
    render(<HostGateways host={host} />);
    const toggle = await screen.findByRole("button", { name: "Alert for gateway WAN_GW" });
    expect(toggle).not.toBeDisabled();
    expect(screen.queryByRole("group")).toBeNull();
  });
});
