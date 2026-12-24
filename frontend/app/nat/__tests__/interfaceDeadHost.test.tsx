import { configure, fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

// RV27 F-3b: a registered firewall that does not answer (502 on its /interfaces) must not turn the Interface field of the dialog into a plain text field.
let held: string[];
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams("") }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }),
    listPortForwards: () => Promise.resolve([]),
    listHosts: () => Promise.resolve([
      { id: "h1", name: "fw-dead", status: "offline", enabled: true }, { id: "h2", name: "fw-ok", status: "online", enabled: true },
    ]),
    listGroups: () => Promise.resolve([]),
    listPolicyHierarchyGroups: () => Promise.resolve([]),
    getInterfaceRoles: () => Promise.resolve({ roles: [] }),
    getHostInterfaces: (id: string) => id === "h1" ? Promise.reject(new Error("502")) : Promise.resolve([{ name: "wan", label: "WAN" }, { name: "lan", label: "LAN" }]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { setViewport } from "@/test/viewport";
import PortForwardPanel from "@/components/PortForwardPanel";

beforeEach(() => {
  forgetPermissions(); resetApprovalStore(); setViewport(1440);
  held = ["hosts.read", "policy.read", "policy.write", "policy.deploy"];
});

describe("New port forward with one unreachable firewall", () => {
  it("keeps the Interface select with the interfaces of the firewall that answered and names the one that did not", async () => {
    render(<PortForwardPanel />);
    fireEvent.click(await screen.findByRole("button", { name: /rules\.new|New/ }));
    const dialog = await screen.findByRole("dialog");
    const select = await within(dialog).findByRole("combobox", { name: /Interface/i });
    expect(within(select).getAllByRole("option").map((o) => o.getAttribute("value"))).toEqual(expect.arrayContaining(["wan", "lan"]));
    expect(await within(dialog).findByText(/fw-dead/)).toBeInTheDocument();     // the note names the firewall that could not be read
  });
});
