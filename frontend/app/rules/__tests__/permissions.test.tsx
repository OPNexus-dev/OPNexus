import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

let held: string[];
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: !held.some((p) => /\.(write|prepare|operate|manage|deploy)$/.test(p)) }),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online" }]),
    getInterfaceRoles: () => Promise.resolve({ roles: [] }),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { setViewport } from "@/test/viewport";
import RulesPage from "../page";

beforeEach(() => { forgetPermissions(); setViewport(1440); });

describe("rules page write buttons follow policy.write (R29b)", () => {
  it("a role that can only look has no usable New rule / Adopt buttons", async () => {
    held = ["hosts.read", "policy.read"];
    render(<RulesPage />);
    const create = await screen.findByRole("button", { name: /rules\.new/ });
    await waitFor(() => expect(create).toBeDisabled());
    expect(screen.getByRole("button", { name: /rules\.adopt\.button/ })).toBeDisabled();
  });

  it("a role that may prepare other things, but not policy, is held back as well", async () => {
    held = ["hosts.read", "policy.read", "hosts.prepare", "vpn.write"];
    render(<RulesPage />);
    const create = await screen.findByRole("button", { name: /rules\.new/ });
    await waitFor(() => expect(create).toBeDisabled());
  });

  it("policy.write enables them", async () => {
    held = ["hosts.read", "policy.read", "policy.write"];
    render(<RulesPage />);
    const create = await screen.findByRole("button", { name: /rules\.new/ });
    await new Promise((r) => setTimeout(r, 50));
    expect(create).toBeEnabled();
    expect(screen.getByRole("button", { name: /rules\.adopt\.button/ })).toBeEnabled();
  });
});
