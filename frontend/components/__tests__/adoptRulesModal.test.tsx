import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

const shown = vi.fn();
const adoptRule = vi.fn();
const rule = (over: Record<string, unknown> = {}) => ({
  uuid: "u1", description: "Tagged", interface: "lan", interface_label: "LAN", interface_roles: [], direction: "in", action: "pass", protocol: "TCP",
  source_net: "any", source_port: "", destination_net: "any", destination_port: "22", enabled: true, log: false, adoptable: true, reasons: [], kept: [],
  matches: [], similar: [], linkable: false, ...over,
});
let listed: unknown[];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    listUnmanagedRules: () => Promise.resolve(listed),
    adoptRule: (...a: unknown[]) => adoptRule(...a),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (...a: unknown[]) => shown(...a) }) }));

import { AdoptRulesModal } from "@/components/AdoptRulesModal";
import type { Host } from "@/lib/api";

const hosts = [{ id: "h1", name: "fw-a", enabled: true }] as unknown as Host[];
const open = () => render(<AdoptRulesModal hosts={hosts} onClose={() => {}} onAdopted={() => {}} />);

beforeEach(() => {
  shown.mockReset(); adoptRule.mockReset();
  listed = [rule({ kept: ["tag"] }), rule({ uuid: "u2", description: "Plain" })];
});

describe("AdoptRulesModal", () => {
  it("says before the click which settings stay as they are on the firewall", async () => {
    open();
    expect(await screen.findByText("adopt.kept")).toBeInTheDocument();      // only the rule with a kept setting carries the line
    expect(screen.getAllByText("adopt.kept")).toHaveLength(1);
  });

  it("shows the categories hint of their own (B-1b), not the general kept line", async () => {
    listed = [rule({ kept: ["categories"] })];
    open();
    expect(await screen.findByText("categoryAssign.keptHint")).toBeInTheDocument();
    expect(screen.queryByText("adopt.kept")).toBeNull();
  });

  it("names them in the message after the adoption, and keeps the plain message for a rule without any", async () => {
    adoptRule.mockResolvedValueOnce({ id: "r1", kept: ["categories"] }).mockResolvedValueOnce({ id: "r2", kept: [] });
    open();
    const buttons = await screen.findAllByRole("button", { name: "rules.adopt.action" });
    fireEvent.click(buttons[0]);
    await waitFor(() => expect(shown).toHaveBeenCalledWith("adopt.adoptedKept", "success"));
    fireEvent.click((await screen.findAllByRole("button", { name: "rules.adopt.action" }))[1]);
    await waitFor(() => expect(shown).toHaveBeenCalledWith("rules.adopt.adopted", "success"));
  });

  it("links a rule that differs only in its categories with the chosen side", async () => {
    adoptRule.mockResolvedValue({ id: "r1", kept: [] });
    listed = [rule({ similar: [{ id: "c1", name: "Tagged", targets: ["fw-b"], diff: [{ field: "categories", central: "Web", live: "Office" }], choose: ["categories"] }] })];
    open();
    fireEvent.click(await screen.findByRole("button", { name: "adopt.link.useFirewallCategories" }));
    await waitFor(() => expect(adoptRule).toHaveBeenCalledWith("h1", "u1", "c1", undefined, "firewall"));
  });
});
