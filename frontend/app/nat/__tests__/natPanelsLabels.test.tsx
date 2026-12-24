import { configure, fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

// RV3-V6 / V7: the NAT edit dialogs name Interface / Source / Destination through the catalog (German: Schnittstelle / Quelle / Ziel, like the review dialog),
// and the card of a 1:1 NAT rule puts spaces around its arrows.
let held: string[];
const oneToOne = () => ({
  id: "o1", config_key: "b-1", description: "Mail server", interface: "wan", source_net: "198.51.100.30", destination_net: "any", external: "203.0.113.30",
  enabled: true, log: false, natreflection: "", nat_type: "binat", source_not: false, created_at: "c", updated_at: "u1", target_host_ids: ["h1"], target_group_ids: [],
  policy_hierarchy_group_id: null, effective_host_ids: ["h1"], workflow_state: "synced",
  workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 }, deployments: [],
});

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams("") }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }),
    listOneToOnes: () => Promise.resolve([oneToOne()]),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online", enabled: true }]),
    listGroups: () => Promise.resolve([]),
    listPolicyHierarchyGroups: () => Promise.resolve([]),
    getInterfaceRoles: () => Promise.resolve({ roles: [] }),
    getHostInterfaces: () => Promise.resolve([{ name: "wan", label: "WAN" }]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { translate } from "@/lib/i18n";
const tr = (lang: "en" | "de", key: string) => translate(lang, key);
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { setViewport } from "@/test/viewport";
import OneToOnePanel from "@/components/OneToOnePanel";

beforeEach(() => {
  forgetPermissions(); resetApprovalStore(); setViewport(1440);
  held = ["hosts.read", "policy.read", "policy.write", "policy.deploy"];
});

describe("NAT panels: German terms and arrow spacing", () => {
  it("the card of a 1:1 NAT rule has a space on both sides of every arrow", async () => {
    render(<OneToOnePanel />);
    const card = (await screen.findByText("Mail server")).closest("div")!.parentElement!;
    expect(card.textContent).toContain("wan · 198.51.100.30 → any → 203.0.113.30");
  });

  it("the edit dialog names Interface, Source and Destination through the catalog (no hard-coded English)", async () => {
    render(<OneToOnePanel />);
    fireEvent.click(await screen.findByRole("button", { name: /rules\.edit/ }));
    const dialog = await screen.findByRole("dialog");
    for (const key of ["natReview.field.interface", "natReview.field.source", "natReview.field.destination"]) expect(within(dialog).getAllByText(key).length).toBeGreaterThan(0);
    for (const word of ["Interface", "Source", "Destination"]) expect(within(dialog).queryByText(word)).toBeNull();
  });

  it("the catalog words are the ones of the review dialog: German Schnittstelle / Quelle / Ziel, English unchanged", () => {
    expect(["interface", "source", "destination"].map((k) => tr("de", `natReview.field.${k}`))).toEqual(["Schnittstelle", "Quelle", "Ziel"]);
    expect(["interface", "source", "destination"].map((k) => tr("en", `natReview.field.${k}`))).toEqual(["Interface", "Source", "Destination"]);
  });
});
