import { act, configure, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 2500 });

let held: string[];
let search = "";
const fwAccountsFleet = vi.fn();
const fwAccountsUnmanaged = vi.fn();
const adoptFwObject = vi.fn();
const adoptAllFwObjects = vi.fn();
const listFwGroups = vi.fn();
const deleteFwGroup = vi.fn();

const cell = (over: Record<string, unknown> = {}) => ({ disabled: false, full_access: false, ssh_keys: 0, expired: false, system: false, password_present: true, otp_present: false, api_key_count: 0, deviates: false, via_ha_sync: false, ...over });
const fleet = () => ({
  hosts: [{ id: "h1", name: "fw1", status: "ok", accounts: 2, management_account: "opnexus", ha_sync_role: null }, { id: "h2", name: "fw2", status: "forbidden", accounts: 0, management_account: null, ha_sync_role: null }, { id: "h3", name: "fw3", status: "too_large", accounts: 0, management_account: null, ha_sync_role: null }],
  accounts: [
    { name: "alice", central_id: "c1", hosts: { h1: cell({ ssh_keys: 2, full_access: true, api_key_count: 1, otp_present: true }) } },
    { name: "bob", central_id: "c2", hosts: { h1: cell({ deviates: true, via_ha_sync: true, disabled: true, expired: true, system: true, password_present: false }) } },
    { name: "carol", central_id: null, hosts: { h1: cell() } },
  ],
  truncated: false,
});
const unmanaged = () => ({
  users: [
    { uuid: "u1", name: "dave", disabled: false, reasons: [], adoptable: true, full_access: true, ssh_keys: 1, central_id: null },
    { uuid: "u2", name: "root", disabled: false, reasons: ["system_account", "name_invalid"], adoptable: false, full_access: true, ssh_keys: 0, central_id: null },
  ],
  groups: [{ uuid: "g1", name: "ops", reasons: [], adoptable: true, members: 2, central_id: "cg1" }, { uuid: "g2", name: "admins", reasons: ["system_group"], adoptable: false, members: 1, central_id: null }],
});
const group = (over: Record<string, unknown> = {}) => ({
  id: "g1", name: "helpdesk", description: "Service desk", privileges: ["page-dashboard-all"], source_networks: ["192.0.2.0/24"], ensure: "present", needs_review: false, adopted_from_host_id: null,
  created_at: "c", updated_at: "u", target_host_ids: ["h1"], target_group_ids: [], effective_host_ids: ["h1"], member_count: 0, workflow_state: "draft",
  workflow_counts: { targets: 1, active_targets: 1, changes: 1, pending: 0, errors: 0, retained: 0 }, deployments: [], ...over,
});

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams(search), usePathname: () => "/accounts/fleet" }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: !held.some((p) => /\.(write|prepare|operate|manage|deploy)$/.test(p)) }),
    fwAccountsFleet: (...a: unknown[]) => fwAccountsFleet(...a),
    fwAccountsUnmanaged: (...a: unknown[]) => fwAccountsUnmanaged(...a),
    adoptFwObject: (...a: unknown[]) => adoptFwObject(...a),
    adoptAllFwObjects: (...a: unknown[]) => adoptAllFwObjects(...a),
    listFwGroups: (...a: unknown[]) => listFwGroups(...a),
    deleteFwGroup: (...a: unknown[]) => deleteFwGroup(...a),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online", enabled: true }, { id: "h2", name: "fw2", status: "online", enabled: true }]),
    listGroups: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { resetApprovalStore } from "@/lib/approval";
import { setViewport } from "@/test/viewport";
import FleetPage from "../fleet/page";
import AdoptPage from "../adopt/page";
import GroupsPage from "../groups/page";

beforeEach(() => {
  forgetPermissions(); resetApprovalStore(); setViewport(1440);
  search = "";
  held = ["hosts.accounts", "accounts.write", "accounts.deploy", "hosts.read"];
  fwAccountsFleet.mockReset(); fwAccountsFleet.mockResolvedValue(fleet());
  fwAccountsUnmanaged.mockReset(); fwAccountsUnmanaged.mockResolvedValue(unmanaged());
  adoptFwObject.mockReset(); adoptFwObject.mockResolvedValue({ id: "x", kind: "user", linked: false });
  adoptAllFwObjects.mockReset(); adoptAllFwObjects.mockResolvedValue({ adopted: [{ kind: "group", id: "1", linked: true }], skipped: [{ kind: "account", uuid: "u2", reasons: ["system_account"] }] });
  listFwGroups.mockReset(); listFwGroups.mockResolvedValue([group()]);
  deleteFwGroup.mockReset(); deleteFwGroup.mockResolvedValue(undefined);
});

describe("the fleet matrix", () => {
  it("shows the accounts times the firewalls with the facts as words, and why a firewall could not be read", async () => {
    render(<FleetPage />);
    const row = (await screen.findByRole("rowheader", { name: /alice/ })).closest("tr")!;
    expect(within(row).getByText("accounts.fleet.fullAccess")).toBeInTheDocument();
    expect(within(row).getByText("accounts.fleet.sshKeys")).toBeInTheDocument();
    expect(within(row).getByText("accounts.fleet.apiKeys")).toBeInTheDocument();
    expect(within(row).getByText("accounts.fleet.passwordPresent")).toBeInTheDocument();
    expect(within(row).getByText("accounts.fleet.otpPresent")).toBeInTheDocument();
    const bob = screen.getByRole("rowheader", { name: /bob/ }).closest("tr")!;
    for (const key of ["deviates", "viaHaSync", "disabled", "expired", "system", "passwordNone"]) expect(within(bob).getByText(`accounts.fleet.${key}`)).toBeInTheDocument();
    expect(screen.getByText("accounts.fleet.hostStatus.ok")).toBeInTheDocument();
    expect(screen.getByText("accounts.fleet.hostStatus.forbidden")).toBeInTheDocument();
    expect(screen.getByText("accounts.fleet.hostStatus.too_large")).toBeInTheDocument();
    expect(within(row).getAllByText("accounts.fleet.absent").length).toBe(2);        // no account on fw2 and fw3, said in text for a screen reader
  });

  it("an account that was rolled out to a firewall and is gone from it says so instead of \"no account\" (R1-1)", async () => {
    const data = fleet();
    data.accounts.push({ name: "erin", central_id: "c9", hosts: {}, missing_on: ["h1"] } as never);
    fwAccountsFleet.mockResolvedValue(data);
    render(<FleetPage />);
    const row = (await screen.findByRole("rowheader", { name: /erin/ })).closest("tr")!;
    expect(within(row).getByText("accounts.fleet.missing")).toBeInTheDocument();                    // fw1: it was rolled out there
    expect(within(row).getAllByText("accounts.fleet.absent").length).toBe(2);                       // fw2, fw3: it never was
    expect(screen.getAllByRole("rowheader")[0].textContent).toMatch(/bob|erin/);                    // sorted with the deviating ones
  });

  it("sorts what deviates first, links a managed account to its page and marks an unmanaged one", async () => {
    render(<FleetPage />);
    await screen.findByRole("rowheader", { name: /alice/ });
    const names = screen.getAllByRole("rowheader").map((h) => h.textContent ?? "");
    expect(names[0]).toMatch(/bob/);
    expect(names[1]).toMatch(/carol/);
    expect(screen.getByRole("link", { name: "alice" })).toHaveAttribute("href", "/accounts/c1");
    expect(screen.getByText("accounts.fleet.unmanaged")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox", { name: "accounts.fleet.onlyAttention" }));
    await waitFor(() => expect(screen.getAllByRole("rowheader").length).toBe(3));   // alice has full access, so all three are of interest
  });

  it("U-T2 F2: on a phone the matrix says that it scrolls (above the table, with the fade) and its first header is the short word, not one that breaks mid-word", async () => {
    render(<FleetPage />);
    await screen.findByRole("rowheader", { name: /alice/ });
    const table = screen.getByRole("table");
    const scroller = table.closest("div.overflow-x-auto") as HTMLElement;
    expect(screen.queryByTestId("scroll-hint")).toBeNull();                                         // everything fits: no line
    for (const [k, v] of [["scrollWidth", 900], ["clientWidth", 300]] as const) Object.defineProperty(scroller, k, { configurable: true, value: v });
    act(() => { scroller.dispatchEvent(new Event("scroll")); });
    const hint = screen.getByTestId("scroll-hint");
    expect(hint).toHaveTextContent("common.scrollHint");
    expect(hint.compareDocumentPosition(scroller) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy(); // the hint is above the table
    expect(document.querySelector('[data-fade="right"]')).not.toBeNull();
    const first = screen.getAllByRole("columnheader")[0];
    expect(first).toHaveTextContent("accounts.fleet.columnUser");
    expect(first.className).not.toContain("overflow-wrap:anywhere");                                  // no mid-word break in a header
  });

  it("without hosts.accounts nothing is read", async () => {
    held = ["hosts.read"];
    render(<FleetPage />);
    expect(await screen.findByText("accounts.lock.read")).toBeInTheDocument();
    expect(fwAccountsFleet).not.toHaveBeenCalled();
  });
});

describe("adopt", () => {
  async function load() {
    render(<AdoptPage />);
    await screen.findByRole("option", { name: "fw1" });
    fireEvent.change(await screen.findByLabelText("accounts.adopt.host"), { target: { value: "h1" } });
    return await screen.findByText("dave");
  }

  it("lists what the firewall has and OPNexus does not track, with the reason for each one that cannot be adopted", async () => {
    await load();
    expect(fwAccountsUnmanaged).toHaveBeenCalledWith("h1");
    expect(screen.getByText("accounts.adopt.reasons.system_account")).toBeInTheDocument();
    expect(screen.getByText("accounts.adopt.reasons.name_invalid")).toBeInTheDocument();
    expect(screen.getByText("accounts.adopt.reasons.system_group")).toBeInTheDocument();
    const boxes = screen.getAllByRole("checkbox", { name: "accounts.adopt.pickOne" });
    expect(boxes.filter((b) => (b as HTMLInputElement).disabled).length).toBe(2);   // root and admins
    expect(screen.getByText("accounts.adopt.linkExisting")).toBeInTheDocument();       // the group "ops" links to the central object of that name
  });

  it("on a phone the entries are cards with their button, no table that scrolls sideways", async () => {
    setViewport(390);
    render(<AdoptPage />);
    await screen.findByRole("option", { name: "fw1" });
    fireEvent.change(screen.getByLabelText("accounts.adopt.host"), { target: { value: "h1" } });
    const list = await screen.findByRole("list", { name: "accounts.adopt.title" });
    expect(screen.queryByRole("table")).toBeNull();
    expect(within(list).getAllByRole("button", { name: "accounts.adopt.one" })).toHaveLength(4);
    expect(within(list).getByText("accounts.adopt.reasons.system_group")).toBeInTheDocument();
    fireEvent.click(within(list).getAllByRole("button", { name: "accounts.adopt.one" })[0]);
    await waitFor(() => expect(adoptFwObject).toHaveBeenCalledWith("h1", "group", "ops"));
  });

  it("adopts one object with its kind and name", async () => {
    await load();
    fireEvent.click(within(screen.getByText("dave").closest("tr")!).getByRole("button", { name: "accounts.adopt.one" }));
    await waitFor(() => expect(adoptFwObject).toHaveBeenCalledWith("h1", "user", "dave"));
    expect(await screen.findByText("accounts.adopt.done")).toBeInTheDocument();
    expect(fwAccountsUnmanaged).toHaveBeenCalledTimes(2);                      // the list is read again afterwards
  });

  it("keeps the named error visible after the list is read again (a stale tab adopts an object that is already managed, RV33: the alert is still there after the reload)", async () => {
    await load();
    adoptFwObject.mockRejectedValueOnce({ code: "ADOPT_ALREADY_MANAGED", params: { name: "dave" } });
    fireEvent.click(within(screen.getByText("dave").closest("tr")!).getByRole("button", { name: "accounts.adopt.one" }));
    await waitFor(() => expect(fwAccountsUnmanaged).toHaveBeenCalledTimes(2));       // the reload ran
    await waitFor(() => expect(screen.queryByText("accounts.fleet.reading")).not.toBeInTheDocument());
    expect(screen.getByRole("alert")).toBeInTheDocument();
  });

  it("the same for a group, and for adopting everything", async () => {
    await load();
    adoptFwObject.mockRejectedValueOnce({ code: "ADOPT_ALREADY_MANAGED", params: { name: "ops" } });
    fireEvent.click(within(screen.getByText("ops").closest("tr")!).getByRole("button", { name: "accounts.adopt.one" }));
    await waitFor(() => expect(fwAccountsUnmanaged).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByText("accounts.fleet.reading")).not.toBeInTheDocument());
    expect(screen.getByRole("alert")).toBeInTheDocument();
    adoptAllFwObjects.mockRejectedValueOnce({ code: "ADOPT_ALREADY_MANAGED", params: { name: "dave" } });
    fireEvent.click(screen.getByRole("button", { name: "accounts.adopt.all" }));
    await waitFor(() => expect(fwAccountsUnmanaged).toHaveBeenCalledTimes(3));
    await waitFor(() => expect(screen.queryByText("accounts.fleet.reading")).not.toBeInTheDocument());
    expect(screen.getByRole("alert")).toBeInTheDocument();
  });

  it("adopts the chosen ones one after another (groups first) and everything possible in one call", async () => {
    await load();
    const boxes = screen.getAllByRole("checkbox", { name: "accounts.adopt.pickOne" }).filter((b) => !(b as HTMLInputElement).disabled);
    boxes.forEach((b) => fireEvent.click(b));
    fireEvent.click(screen.getByRole("button", { name: "accounts.adopt.selected" }));
    await waitFor(() => expect(adoptFwObject).toHaveBeenCalledTimes(2));
    expect(adoptFwObject.mock.calls).toEqual([["h1", "group", "ops"], ["h1", "user", "dave"]]);
    fireEvent.click(screen.getByRole("button", { name: "accounts.adopt.all" }));
    await waitFor(() => expect(adoptAllFwObjects).toHaveBeenCalledWith("h1"));
    expect(await screen.findByText("accounts.adopt.allDone")).toBeInTheDocument();
  });

  it("without accounts.write the buttons are disabled and locked", async () => {
    held = ["hosts.accounts", "hosts.read"];
    await load();
    await waitFor(() => expect(screen.getByRole("button", { name: "accounts.adopt.all" })).toBeDisabled());
    expect(screen.getAllByRole("button", { name: "accounts.adopt.one" }).every((b) => (b as HTMLButtonElement).disabled)).toBe(true);
    expect(screen.getAllByRole("group", { name: "permissionLock.label" }).length).toBeGreaterThan(0);
  });

  it("takes the firewall from the address (?host=)", async () => {
    search = "host=h2";
    render(<AdoptPage />);
    await waitFor(() => expect(fwAccountsUnmanaged).toHaveBeenCalledWith("h2"));
  });
});

describe("the groups page", () => {
  it("lists a group with its rights, members and networks; delete is possible only for an unused group", async () => {
    listFwGroups.mockResolvedValue([group(), group({ id: "g2", name: "ops", member_count: 3 })]);
    render(<GroupsPage />);
    expect(await screen.findByText("helpdesk")).toBeInTheDocument();
    const deletes = screen.getAllByRole("button", { name: /rules\.delete/ });
    expect(deletes[0]).toBeEnabled();
    expect(deletes[1]).toBeDisabled();
    expect(screen.getByText("accounts.groups.deleteBlockedMembers")).toBeInTheDocument();
    fireEvent.click(deletes[0]);
    await waitFor(() => expect(deleteFwGroup).toHaveBeenCalledWith("g1"));
  });

  it("a group that is still on a firewall cannot be deleted either", async () => {
    listFwGroups.mockResolvedValue([group({ deployments: [{ host_id: "h1", host_name: "fw1", status: "success", message: null, revert_deadline: null }] })]);
    render(<GroupsPage />);
    await screen.findByText("helpdesk");
    expect(screen.getByRole("button", { name: /rules\.delete/ })).toBeDisabled();
    expect(screen.getByText("accounts.groups.deleteBlockedDeployed")).toBeInTheDocument();
  });

  it("without accounts.deploy the rollout button is locked, without accounts.write editing is", async () => {
    held = ["hosts.accounts", "hosts.read"];
    render(<GroupsPage />);
    await screen.findByText("helpdesk");
    await waitFor(() => expect(screen.getByRole("button", { name: /rules\.reviewPush/ })).toBeDisabled());
    expect(screen.getByRole("button", { name: /rules\.edit/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /accounts\.groups\.new/ })).toBeDisabled();
  });
});
