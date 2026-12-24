import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { summary } from "@/test/approvals";

// R18 F2: Settings > Access > Approvals. The values of the duty, saved with the version they were loaded with (R23), a Save button that is
// grey without a change, and a notice instead of an overwrite when somebody else saved first.
const m = vi.hoisted(() => ({
  me: vi.fn(), approvalSettings: vi.fn(), saveApprovalSettings: vi.fn(), listHosts: vi.fn(), approvalSummary: vi.fn(), listApprovals: vi.fn(),
}));
const confirmAnswer = vi.hoisted(() => ({ value: true, asked: [] as string[] }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {},
  errorMessage: (e: unknown, fallback?: string) => `err:${(e as { code?: string }).code ?? fallback ?? "?"}`,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => (text: string) => { confirmAnswer.asked.push(text); return Promise.resolve(confirmAnswer.value); } }));

import { ApiError } from "@/lib/api";
import { ApprovalSettingsSection } from "@/components/ApprovalSettingsSection";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";

const cfg = (over: Record<string, unknown> = {}) => ({
  mode: "all", applies_to: "everyone", allow_self_approval: false, expiry_hours: 72, host_ids: [], effective_host_ids: [], approver_accounts: 2, version: "v1",
  updated_at: "2026-12-04T10:00:00Z", updated_by: "admin", ...over,
});
const hosts = [
  { id: "h1", name: "fw-a", cluster_name: "ha1" }, { id: "h2", name: "fw-b", cluster_name: "ha1" }, { id: "h3", name: "fw-c", cluster_name: null },
];
const writer = ["approvals.read", "settings.write"];

async function open(config: ReturnType<typeof cfg>, permissions = writer) {
  m.me.mockResolvedValue({ authenticated: true, permissions });
  m.approvalSettings.mockResolvedValue(config);
  render(<ApprovalSettingsSection />);
  await screen.findByRole("radiogroup", { name: "approvals.settings.modeLabel" });
}
const save = () => screen.getByRole("button", { name: "common.save" });
const expiry = () => screen.getByRole("spinbutton") as HTMLInputElement;

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  confirmAnswer.value = true; confirmAnswer.asked.length = 0;
  resetApprovalStore(); forgetPermissions();
  m.listHosts.mockResolvedValue(hosts);
  m.approvalSummary.mockResolvedValue(summary());
  m.listApprovals.mockResolvedValue([]);
});

describe("showing", () => {
  it("is not there for an account that may not read approvals, and asks for nothing", async () => {
    m.me.mockResolvedValue({ authenticated: true, permissions: ["settings.write"] });
    const { container } = render(<ApprovalSettingsSection />);
    await act(async () => { await new Promise((r) => setTimeout(r, 30)); });
    expect(container).toBeEmptyDOMElement();
    expect(m.approvalSettings).not.toHaveBeenCalled();
  });

  it("is not there on a server that does not know approvals (404) and shows no error box", async () => {
    m.me.mockResolvedValue({ authenticated: true, permissions: writer });
    m.approvalSettings.mockRejectedValue(new ApiError(404, "nf"));
    const { container } = render(<ApprovalSettingsSection />);
    await waitFor(() => expect(container).toBeEmptyDOMElement());
  });

  it("shows the values, the number of approver accounts and a grey Save", async () => {
    await open(cfg({ expiry_hours: 48, approver_accounts: 1, allow_self_approval: true }));
    expect(screen.getByRole("radio", { name: "approvals.settings.mode.all" })).toBeChecked();
    expect(expiry().value).toBe("48");
    expect(screen.getByTestId("approver-accounts")).toHaveTextContent('"count":1');
    expect(screen.getByTestId("approver-accounts")).not.toHaveTextContent("approvals.settings.selfApprovalInactive");
    expect(save()).toBeDisabled();
  });

  it("says when self-approval does not take effect (more than one approver)", async () => {
    await open(cfg({ allow_self_approval: true, approver_accounts: 3 }));
    expect(screen.getByTestId("approver-accounts")).toHaveTextContent("approvals.settings.selfApprovalInactive");
  });

  it("with the duty off only the mode is offered", async () => {
    await open(cfg({ mode: "off" }));
    expect(screen.queryByRole("spinbutton")).toBeNull();
    expect(screen.queryByRole("radiogroup", { name: "approvals.settings.appliesToLabel" })).toBeNull();
  });

  it("an account without settings.write sees the values but cannot change them", async () => {
    await open(cfg(), ["approvals.read"]);
    expect(screen.getByRole("radio", { name: "approvals.settings.mode.off" })).toBeDisabled();
    expect(expiry()).toBeDisabled();
    expect(save()).toBeDisabled();
  });
});

describe("saving", () => {
  it("Save wakes up with the first change, sends everything with the version, and is grey again after the answer", async () => {
    await open(cfg());
    fireEvent.change(expiry(), { target: { value: "24" } });
    expect(save()).toBeEnabled();
    m.saveApprovalSettings.mockResolvedValue(cfg({ expiry_hours: 24, version: "v2" }));
    fireEvent.click(save());
    await waitFor(() => expect(m.saveApprovalSettings).toHaveBeenCalledTimes(1));
    expect(m.saveApprovalSettings).toHaveBeenCalledWith({ mode: "all", applies_to: "everyone", allow_self_approval: false, expiry_hours: 24, host_ids: [], expected_version: "v1" });
    await screen.findByText("approvals.settings.saved");
    expect(save()).toBeDisabled();
    // the navigation learns the new state at once
    await waitFor(() => expect(m.approvalSummary.mock.calls.length).toBeGreaterThan(0));
  });

  it("changing something and changing it back leaves Save grey", async () => {
    await open(cfg());
    fireEvent.change(expiry(), { target: { value: "24" } });
    fireEvent.change(expiry(), { target: { value: "72" } });
    expect(save()).toBeDisabled();
  });

  it("the expiry must be a whole number of hours from 1 to 720", async () => {
    await open(cfg());
    for (const bad of ["0", "721", "1.5", ""]) {
      fireEvent.change(expiry(), { target: { value: bad } });
      expect(save()).toBeDisabled();
    }
    for (const good of ["1", "720"]) {
      fireEvent.change(expiry(), { target: { value: good } });
      expect(save()).toBeEnabled();
    }
  });

  it("who it applies to and self-approval go with the save", async () => {
    await open(cfg({ approver_accounts: 1 }));
    fireEvent.click(screen.getByRole("radio", { name: /appliesTo\.non_approvers/ }));
    fireEvent.click(screen.getByRole("checkbox", { name: "approvals.settings.selfApproval" }));
    m.saveApprovalSettings.mockResolvedValue(cfg({ version: "v2" }));
    fireEvent.click(save());
    await waitFor(() => expect(m.saveApprovalSettings).toHaveBeenCalled());
    expect(m.saveApprovalSettings.mock.calls[0][0]).toMatchObject({ applies_to: "non_approvers", allow_self_approval: true });
  });

  it("switching the duty off asks first (it withdraws the open requests); 'no' saves nothing", async () => {
    confirmAnswer.value = false;
    await open(cfg());
    fireEvent.click(screen.getByRole("radio", { name: "approvals.settings.mode.off" }));
    fireEvent.click(save());
    await waitFor(() => expect(confirmAnswer.asked).toHaveLength(1));
    await act(async () => {});
    expect(m.saveApprovalSettings).not.toHaveBeenCalled();
    confirmAnswer.value = true;
    m.saveApprovalSettings.mockResolvedValue(cfg({ mode: "off", version: "v2" }));
    fireEvent.click(save());
    await waitFor(() => expect(m.saveApprovalSettings).toHaveBeenCalledTimes(1));
    expect(m.saveApprovalSettings.mock.calls[0][0].mode).toBe("off");
  });

  it("a failure is shown and the form keeps what was typed", async () => {
    await open(cfg());
    fireEvent.change(expiry(), { target: { value: "24" } });
    m.saveApprovalSettings.mockRejectedValue(new ApiError(422, "x", "APPROVAL_SETTINGS_INVALID"));
    fireEvent.click(save());
    expect(await screen.findByRole("alert")).toHaveTextContent("err:APPROVAL_SETTINGS_INVALID");
    expect(expiry().value).toBe("24");
    expect(save()).toBeEnabled();
  });
});

describe("somebody saved first (R23)", () => {
  it("shows the notice with the name, keeps the input, reloads on request, and then saves with the new version", async () => {
    await open(cfg());
    fireEvent.change(expiry(), { target: { value: "24" } });
    m.saveApprovalSettings.mockRejectedValueOnce(new ApiError(409, "x", "EDIT_CONFLICT_BY", { by: "alice", at: "2026-12-05T09:00:00Z" }));
    fireEvent.click(save());
    const notice = await screen.findByTestId("edit-conflict");
    expect(notice).toHaveTextContent("alice");
    expect(expiry().value).toBe("24");
    expect(screen.queryByText(/err:EDIT_CONFLICT_BY/)).toBeNull();

    m.approvalSettings.mockResolvedValue(cfg({ expiry_hours: 100, version: "v2" }));
    fireEvent.click(within(notice).getByRole("button", { name: "editConflict.reload" }));
    await waitFor(() => expect(screen.queryByTestId("edit-conflict")).toBeNull());
    await waitFor(() => expect(expiry().value).toBe("100"));
    expect(save()).toBeDisabled();
    fireEvent.change(expiry(), { target: { value: "24" } });
    m.saveApprovalSettings.mockResolvedValue(cfg({ expiry_hours: 24, version: "v3" }));
    fireEvent.click(save());
    await waitFor(() => expect(m.saveApprovalSettings).toHaveBeenCalledTimes(2));
    expect(m.saveApprovalSettings.mock.calls[1][0].expected_version).toBe("v2");
  });
});

describe("selected firewalls", () => {
  it("lists the firewalls, shows a cluster partner as included, and sends only the ones that were picked", async () => {
    await open(cfg({ mode: "selected" }));
    const list = screen.getByRole("list", { name: "approvals.settings.hosts" });
    expect(within(list).getAllByRole("checkbox")).toHaveLength(3);
    expect(screen.getByText("approvals.settings.noneSelected")).toBeInTheDocument();
    fireEvent.click(within(list).getByRole("checkbox", { name: /fw-a/ }));
    const partner = within(list).getByRole("checkbox", { name: /fw-b/ }) as HTMLInputElement;
    expect(partner.checked).toBe(true);
    expect(partner.disabled).toBe(true);
    expect(list).toHaveTextContent("approvals.settings.partner");
    expect((within(list).getByRole("checkbox", { name: /fw-c/ }) as HTMLInputElement).checked).toBe(false);
    m.saveApprovalSettings.mockResolvedValue(cfg({ mode: "selected", host_ids: ["h1"], effective_host_ids: ["h1", "h2"], version: "v2" }));
    fireEvent.click(save());
    await waitFor(() => expect(m.saveApprovalSettings).toHaveBeenCalled());
    expect(m.saveApprovalSettings.mock.calls[0][0]).toMatchObject({ mode: "selected", host_ids: ["h1"] });
  });

  it("the filter narrows the list, a picked firewall can be taken out again", async () => {
    await open(cfg({ mode: "selected", host_ids: ["h3"], effective_host_ids: ["h3"] }));
    const list = screen.getByRole("list", { name: "approvals.settings.hosts" });
    expect((within(list).getByRole("checkbox", { name: /fw-c/ }) as HTMLInputElement).checked).toBe(true);
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "fw-c" } });
    expect(within(list).getAllByRole("checkbox")).toHaveLength(1);
    fireEvent.click(within(list).getByRole("checkbox"));
    expect(save()).toBeEnabled();
  });
});

// ── Q-1: the kinds of change ───────────────────────────────────────────────────────────────────────────────────────────
const ALL8 = ["policy", "vpn", "certificates", "network", "accounts", "system", "plugins", "ids"];
const OFFERED = ["policy", "vpn", "certificates", "network", "system"];
const withAreas = (over: Record<string, unknown> = {}) => cfg({ areas: ALL8, available_areas: OFFERED, ...over });
const openAreas = () => fireEvent.click(screen.getByRole("button", { name: /approvals\.settings\.areasTitle/ }));
const areaBox = (name: string) => screen.getByRole("checkbox", { name: `approvals.settings.area.${name}` }) as HTMLInputElement;

describe("the kinds of change (Q-1)", () => {
  it("is a closed section with the summary in its title, and lists the offered kinds when opened", async () => {
    await open(withAreas());
    const heading = screen.getByRole("button", { name: /approvals\.settings\.areasTitle/ });
    expect(heading).toHaveAttribute("aria-expanded", "false");
    expect(heading).toHaveTextContent("approvals.settings.areasAll");
    expect(screen.queryByRole("list", { name: "approvals.settings.areasTitle" })).toBeNull();
    openAreas();
    const list = screen.getByRole("list", { name: "approvals.settings.areasTitle" });
    expect(within(list).getAllByRole("checkbox").map((b) => (b as HTMLInputElement).checked)).toEqual([true, true, true, true, true]);   // only the five this version has routes for
    expect(within(list).queryByRole("checkbox", { name: "approvals.settings.area.accounts" })).toBeNull();
    expect(screen.getByText("approvals.settings.areasFuture")).toBeInTheDocument();
    expect(screen.getByText("approvals.settings.areasRollouts")).toBeInTheDocument();
  });

  it("is not there while the duty is off", async () => {
    await open(withAreas({ mode: "off" }));
    expect(screen.queryByRole("button", { name: /areasTitle/ })).toBeNull();
  });

  it("an older server (no kinds in the answer) shows no section and sends no kinds", async () => {
    await open(cfg());
    expect(screen.queryByRole("button", { name: /areasTitle/ })).toBeNull();
    fireEvent.change(expiry(), { target: { value: "24" } });
    m.saveApprovalSettings.mockResolvedValue(cfg({ expiry_hours: 24, version: "v2" }));
    fireEvent.click(save());
    await waitFor(() => expect(m.saveApprovalSettings).toHaveBeenCalled());
    expect(m.saveApprovalSettings.mock.calls[0][0]).not.toHaveProperty("areas");
  });

  it("unticking a kind asks once (the duty stays on), names it, and sends the kinds that are left", async () => {
    await open(withAreas());
    openAreas();
    expect(save()).toBeDisabled();
    fireEvent.click(areaBox("system"));
    expect(screen.getByRole("button", { name: /areasTitle/ })).toHaveTextContent('approvals.settings.areasSome {"count":4,"total":5}');
    expect(save()).toBeEnabled();
    m.saveApprovalSettings.mockResolvedValue(withAreas({ areas: ALL8.filter((a) => a !== "system"), version: "v2" }));
    fireEvent.click(save());
    await waitFor(() => expect(m.saveApprovalSettings).toHaveBeenCalledTimes(1));
    expect(confirmAnswer.asked).toHaveLength(1);
    expect(confirmAnswer.asked[0]).toContain("approvals.settings.areasRemoveConfirm");
    expect(confirmAnswer.asked[0]).toContain("approvals.settings.area.system");
    expect(m.saveApprovalSettings.mock.calls[0][0]).toMatchObject({ areas: ["policy", "vpn", "certificates", "network"], expected_version: "v1" });
    await screen.findByText("approvals.settings.saved");
    expect(save()).toBeDisabled();
  });

  it("'no' to the question saves nothing and keeps the ticks", async () => {
    confirmAnswer.value = false;
    await open(withAreas());
    openAreas();
    fireEvent.click(areaBox("network"));
    fireEvent.click(save());
    await waitFor(() => expect(confirmAnswer.asked).toHaveLength(1));
    await act(async () => {});
    expect(m.saveApprovalSettings).not.toHaveBeenCalled();
    expect(areaBox("network").checked).toBe(false);
  });

  it("ticking a kind again asks nothing, and switching the duty on together with fewer kinds asks nothing either", async () => {
    await open(withAreas({ areas: ["policy", "vpn", "certificates", "accounts", "plugins", "ids"] }));
    openAreas();
    expect(areaBox("network").checked).toBe(false);
    fireEvent.click(areaBox("network"));
    m.saveApprovalSettings.mockResolvedValue(withAreas({ version: "v2" }));
    fireEvent.click(save());
    await waitFor(() => expect(m.saveApprovalSettings).toHaveBeenCalledTimes(1));
    expect(confirmAnswer.asked).toHaveLength(0);                                    // taking a kind back in is no weakening
    expect(m.saveApprovalSettings.mock.calls[0][0].areas).toEqual(["policy", "vpn", "certificates", "network"]);
  });

  it("the last ticked kind cannot be unticked and says how to need no approval at all", async () => {
    await open(withAreas({ areas: ["policy", "accounts", "plugins", "ids"] }));
    openAreas();
    const last = areaBox("policy");
    expect(last.checked).toBe(true);
    expect(last).toBeDisabled();
    expect(screen.getAllByText("approvals.settings.areasLastLocked").length).toBeGreaterThan(0);
    fireEvent.click(last);
    expect(last.checked).toBe(true);
    expect(save()).toBeDisabled();
  });

  it("an account without settings.write sees the ticks but cannot change them, and the Save button says why", async () => {
    await open(withAreas(), ["approvals.read"]);
    openAreas();
    expect(areaBox("vpn")).toBeDisabled();
    expect(save()).toBeDisabled();
    expect(screen.getByRole("group", { name: /permissionLock\.label/ })).toBeInTheDocument();
  });

  it("a refusal for 'none left' shows its own sentence", async () => {
    await open(withAreas());
    openAreas();
    fireEvent.click(areaBox("system"));
    m.saveApprovalSettings.mockRejectedValue(new ApiError(422, "x", "APPROVAL_SETTINGS_INVALID", { field: "areas", reason: "none_left" }));
    fireEvent.click(save());
    expect(await screen.findByRole("alert")).toHaveTextContent("approvals.settings.reason.none_left");
  });
});

describe("nobody or only one can approve (Q-1)", () => {
  it("no approver: a warning with a link to the roles, and the duty is still saved", async () => {
    await open(withAreas({ approver_accounts: 0 }));
    const hint = screen.getByTestId("approver-hint");
    expect(hint).toHaveAttribute("role", "status");
    expect(hint).toHaveTextContent("approvals.settings.noApprover");
    expect(within(hint).getByRole("link", { name: "approvals.settings.noApproverRoles" })).toHaveAttribute("href", "#roles");
    fireEvent.change(expiry(), { target: { value: "24" } });
    m.saveApprovalSettings.mockResolvedValue(withAreas({ approver_accounts: 0, expiry_hours: 24, version: "v2" }));
    fireEvent.click(save());
    await waitFor(() => expect(m.saveApprovalSettings).toHaveBeenCalled());
  });

  it("one approver under 'all accounts' without self-approval: the button allows it (saved with Save), the hint goes away", async () => {
    await open(withAreas({ approver_accounts: 1 }));
    const hint = screen.getByTestId("approver-hint");
    expect(hint).toHaveTextContent("approvals.settings.singleApprover");
    expect(hint).toHaveTextContent("approvals.settings.singleApproverOr");
    expect(save()).toBeDisabled();
    fireEvent.click(within(hint).getByRole("button", { name: "approvals.settings.singleApproverAllow" }));
    expect(screen.queryByTestId("approver-hint")).toBeNull();
    expect(screen.getByRole("checkbox", { name: "approvals.settings.selfApproval" })).toBeChecked();
    expect(m.saveApprovalSettings).not.toHaveBeenCalled();                          // nothing is saved until Save
    expect(save()).toBeEnabled();
  });

  it.each([
    ["a single approver who may approve their own requests", { approver_accounts: 1, allow_self_approval: true }],
    ["'non-approvers only'", { approver_accounts: 1, applies_to: "non_approvers" }],
    ["two approvers", { approver_accounts: 2 }],
    ["the duty off", { approver_accounts: 0, mode: "off" }],
  ])("no hint with %s", async (_name, over) => {
    await open(withAreas(over));
    expect(screen.queryByTestId("approver-hint")).toBeNull();
  });
});
