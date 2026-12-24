import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

let held: string[];
let search = "";
const listNpts = vi.fn();
const previewNpt = vi.fn();
const nptEvents = vi.fn();
const nptRevisions = vi.fn();
const dep = (status: string) => ({ host_id: "h1", host_name: "fw1", status, revert_deadline: null, message: null });
const rule = (over: Record<string, unknown> = {}) => ({
  id: "n1", config_key: "npt-1", description: "LAN prefix", interface: "wan", source_net: "fd00:1234:5678::/48", destination_net: "2001:db8:abcd::/48",
  trackif: "", enabled: true, log: false, created_at: "c", updated_at: "u1", target_host_ids: ["h1"], target_group_ids: [], policy_hierarchy_group_id: null,
  effective_host_ids: ["h1"], workflow_state: "synced",
  workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 }, deployments: [dep("success")], ...over,
});

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams(search) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: !held.some((p) => /\.(write|prepare|operate|manage|deploy)$/.test(p)) }),
    listNpts: (...a: unknown[]) => listNpts(...a),
    previewNpt: (...a: unknown[]) => previewNpt(...a),
    nptEvents: (...a: unknown[]) => nptEvents(...a),
    nptRevisions: (...a: unknown[]) => nptRevisions(...a),
    nptTargetCheck: () => Promise.resolve({ hosts: [] }),
    nptManagementCheck: () => Promise.resolve({ risk: "none", hosts: [] }),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online", enabled: true }]),
    listGroups: () => Promise.resolve([]),
    listPolicyHierarchyGroups: () => Promise.resolve([]),
    getInterfaceRoles: () => Promise.resolve({ roles: [] }),
    getHostInterfaces: () => Promise.resolve([{ name: "wan", label: "WAN" }, { name: "lan", label: "LAN" }]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { translate } from "@/lib/i18n";
const tr = (lang: "en" | "de", key: string) => translate(lang, key);
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { setViewport } from "@/test/viewport";
import NatPage from "../page";
import NptPanel from "@/components/NptPanel";

beforeEach(() => {
  forgetPermissions(); resetApprovalStore(); setViewport(1440);
  search = ""; held = ["hosts.read", "policy.read", "policy.write", "policy.deploy"];
  listNpts.mockReset(); listNpts.mockResolvedValue([rule()]);
  previewNpt.mockReset(); nptEvents.mockReset(); nptRevisions.mockReset(); nptEvents.mockResolvedValue([]); nptRevisions.mockResolvedValue([]);
});

describe("the NPTv6 tab of the NAT page (1.47, B-6)", () => {
  it("is the fifth tab, between Outbound NAT and the live drift", () => {
    render(<NatPage />);
    const names = screen.getAllByRole("tab").map((t) => t.textContent);
    expect(names).toEqual(["nat.tab.port_forward", "nat.tab.one_to_one", "nat.tab.outbound_nat", "nat.tab.npt", "nat.liveDrift"]);
  });

  it("does not load NPTv6 rules until the tab is opened, then loads them", async () => {
    render(<NatPage />);
    await new Promise((r) => setTimeout(r, 50));
    expect(listNpts).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("tab", { name: "nat.tab.npt" }));
    expect(await screen.findByText("LAN prefix")).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "nat.tab.npt" })).toHaveAttribute("aria-selected", "true");
  });

  it("opens straight on the tab for ?type=npt (a search hit or an approval link)", async () => {
    search = "type=npt&rule=n1";
    render(<NatPage />);
    expect(screen.getByRole("tab", { name: "nat.tab.npt" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByText("LAN prefix")).toBeInTheDocument();
  });

  it("is reachable with the keyboard: ArrowRight from Outbound NAT moves to NPTv6", () => {
    search = "type=outbound-nat";
    render(<NatPage />);
    const outbound = screen.getByRole("tab", { name: "nat.tab.outbound_nat" });
    outbound.focus();
    fireEvent.keyDown(outbound, { key: "ArrowRight" });
    expect(screen.getByRole("tab", { name: "nat.tab.npt" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tab", { name: "nat.tab.npt" })).toHaveFocus();
  });
});

describe("the NPTv6 list", () => {
  it("shows internal prefix, external prefix, and a track interface or the interface prefix when there is no external one", async () => {
    listNpts.mockResolvedValue([
      rule(),
      rule({ id: "n2", description: "Tracked", destination_net: "", trackif: "lan" }),
      rule({ id: "n3", description: "Plain", destination_net: "" }),
    ]);
    render(<NptPanel />);
    expect(await screen.findByText(/fd00:1234:5678::\/48 → 2001:db8:abcd::\/48/)).toBeInTheDocument();
    expect(screen.getByText(/→ nat\.npt\.trackShort/)).toBeInTheDocument();
    expect(screen.getByText(/→ nat\.npt\.interfaceAddress/)).toBeInTheDocument();
  });

  it("shows the empty state in its own words", async () => {
    listNpts.mockResolvedValue([]);
    render(<NptPanel />);
    expect(await screen.findByText("nat.npt.none")).toBeInTheDocument();
  });
});

describe("a role without the right sees why (PermissionLock)", () => {
  it("without policy.write New and Adopt are disabled and carry the lock with the permission named", async () => {
    held = ["hosts.read", "policy.read"];
    render(<NptPanel />);
    await screen.findByRole("button", { name: /rules\.new/ });
    // the lock wraps the buttons once the permissions are known: ask again instead of holding on to the first element
    await waitFor(() => expect(screen.getByRole("button", { name: /rules\.new/ })).toBeDisabled());
    expect(screen.getByRole("button", { name: /adopt\.button/ })).toBeDisabled();
    const locks = await screen.findAllByRole("group", { name: "permissionLock.label" });
    expect(locks.length).toBe(3);      // New, Adopt and the review button of the listed rule (without policy.write there is no policy.deploy either)
    locks.forEach((lock) => expect(lock.querySelector("svg")).toHaveAttribute("aria-hidden", "true"));
  });

  it("without policy.deploy the review button of a rule is disabled and locked", async () => {
    held = ["hosts.read", "policy.read", "policy.write"];
    render(<NptPanel />);
    const review = await screen.findByRole("button", { name: /rules\.reviewPush/ });
    await waitFor(() => expect(review).toBeDisabled());
    expect((await screen.findAllByRole("group", { name: "permissionLock.label" })).length).toBeGreaterThan(0);
  });

  it("with both rights nothing is locked", async () => {
    render(<NptPanel />);
    const create = await screen.findByRole("button", { name: /rules\.new/ });
    await new Promise((r) => setTimeout(r, 50));
    expect(create).toBeEnabled();
    expect(screen.queryAllByRole("group", { name: "permissionLock.label" })).toHaveLength(0);
  });
});

describe("the editor", () => {
  it("refuses a track interface together with an external prefix before anything is sent", async () => {
    listNpts.mockResolvedValue([]);
    render(<NptPanel />);
    fireEvent.click(await screen.findByRole("button", { name: /rules\.new/ }));
    fireEvent.change(await screen.findByPlaceholderText("2001:db8:abcd::/48"), { target: { value: "2001:db8:abcd::/48" } });
    const select = screen.getAllByLabelText("nat.npt.trackInterface").find((el) => el.tagName === "SELECT") as HTMLSelectElement;
    fireEvent.change(select, { target: { value: "lan" } });
    expect(await screen.findByText("nat.npt.trackAndPrefix")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /rules\.saveDraft/ })).toBeDisabled();
  });
});


describe("the editor asks before it throws away what was typed (U26)", () => {
  it("Escape after typing asks first and keeps the dialog; without input it closes at once", async () => {
    listNpts.mockResolvedValue([]);
    render(<NptPanel />);
    fireEvent.click(await screen.findByRole("button", { name: /rules\.new/ }));
    await screen.findByRole("dialog");
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /rules\.new/ }));
    const description = (await screen.findAllByRole("textbox"))[0];
    fireEvent.change(description, { target: { value: "typed" } });
    fireEvent.keyDown(window, { key: "Escape" });
    expect(await screen.findByText("common.discardTitle")).toBeInTheDocument();
    expect(screen.getAllByRole("dialog").length).toBeGreaterThan(0);
  });
});

describe("the review table reads like a sentence, not like the field names (U27)", () => {
  const plan = (changes: { field: string; before: unknown; after: unknown }[], action = "create") => ({
    token: "t1", can_deploy: true, warnings: [], hosts: [{ host_id: "h1", host_name: "fw1", action, status: null, message: null, can_remove: false, can_retry_rollback: false, changes }],
  });

  it("names the track interface, shows the switches as Yes/No and says what happens on the firewall", async () => {
    previewNpt.mockResolvedValue(plan([
      { field: "trackif", before: null, after: "lan" }, { field: "enabled", before: "0", after: "1" }, { field: "log", before: null, after: "0" },
    ]));
    render(<NptPanel />);
    fireEvent.click(await screen.findByRole("button", { name: /rules\.reviewPush/ }));
    expect(await screen.findByText("trackif")).toBeInTheDocument();                // t() echoes keys here: the field has a word in the catalog (checked below)
    expect(tr("en", "fields.trackif")).toBe("Track interface");
    expect(tr("de", "fields.trackif")).toBe("Schnittstelle verfolgen");
    expect(screen.getByText("nat.npt.action.create")).toBeInTheDocument();
    expect(screen.getAllByText("review.yes").length).toBe(1);
    expect(screen.getAllByText("review.no").length).toBe(2);
  });
});

describe("a roll-out that was taken back stays visible (U25) and the history lists what happened (U27)", () => {
  it("the card says so while nothing is pending, and not while a confirmation is pending", async () => {
    listNpts.mockResolvedValue([rule({ deployments: [], workflow_state: "draft", rolled_back_at: "2026-12-20T10:00:00Z" })]);
    const { unmount } = render(<NptPanel />);
    expect(await screen.findByTestId("npt-rolled-back")).toBeInTheDocument();
    unmount();
    listNpts.mockResolvedValue([rule({ deployments: [dep("pending")], rolled_back_at: "2026-12-20T10:00:00Z" })]);
    render(<NptPanel />);
    await screen.findByText("LAN prefix");
    expect(screen.queryByTestId("npt-rolled-back")).not.toBeInTheDocument();
  });

  it("R-C C14: while a change waits for its confirmation, Review & roll out and Delete are off and the card says why", async () => {
    listNpts.mockResolvedValue([rule({ deployments: [dep("pending")] })]);
    render(<NptPanel />);
    await screen.findByText("LAN prefix");
    expect(screen.getByRole("button", { name: /rules\.reviewPush/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /rules\.delete/ })).toBeDisabled();
    expect(screen.getByTestId("npt-open-reason-n1")).toHaveTextContent("nat.npt.openFirst");
  });

  it("R-C C14: with nothing open the buttons are on and there is no reason line", async () => {
    render(<NptPanel />);
    await screen.findByText("LAN prefix");
    expect(screen.getByRole("button", { name: /rules\.reviewPush/ })).toBeEnabled();
    expect(screen.getByRole("button", { name: /rules\.delete/ })).toBeEnabled();
    expect(screen.queryByTestId("npt-open-reason-n1")).toBeNull();
  });

  it("the history of a rule lists the roll-outs and the roll-back next to the versions", async () => {
    nptRevisions.mockResolvedValue([]);
    nptEvents.mockResolvedValue([
      { id: "e2", created_at: "2026-12-20T10:03:00Z", actor: "system:rollback", action: "rollback", status: "removed", host_name: "fw1", message: null },
      { id: "e1", created_at: "2026-12-20T10:00:00Z", actor: "admin", action: "deploy", status: "pending", host_name: "fw1", message: null },
    ]);
    render(<NptPanel />);
    fireEvent.click(await screen.findByRole("button", { name: "rules.historyTitle" }));
    const events = await screen.findByTestId("npt-events");
    await waitFor(() => expect(events.textContent).toContain("nat.npt.event.rollback.removed"));
    expect(events.textContent).toContain("nat.npt.event.deploy.pending");
    expect(events.textContent).toContain("nat.npt.event.byAuto");
  });
});

describe("the open tab is in the address (U28)", () => {
  it("opening NPTv6 writes ?type=npt, the first tab writes the plain page address", async () => {
    const spy = vi.spyOn(window.history, "replaceState");
    render(<NatPage />);
    fireEvent.click(screen.getByRole("tab", { name: "nat.tab.npt" }));
    expect(spy.mock.calls.map((c) => c[2])).toContain("/nat?type=npt");
    fireEvent.click(screen.getByRole("tab", { name: "nat.tab.port_forward" }));
    expect(spy.mock.calls.map((c) => c[2])).toContain("/nat?type=port-forward");
    spy.mockRestore();
  });
});
