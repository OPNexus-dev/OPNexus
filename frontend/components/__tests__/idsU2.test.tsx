import { configure, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

let held: string[];
let checkAnswer: () => Promise<unknown>;
let profiles: unknown[];
const removeDeployment = vi.fn();
const toast = vi.fn();
const push = vi.fn();
const rollout = vi.fn();
const profile = (over: Record<string, unknown> = {}) => ({
  id: "p1", config_key: "ids1", name: "Edge IDS", description: "", enabled: true, mode: "ids", ips_engine: "netmap", interfaces: ["lan"], promisc: false, homenet: [], mpm_algo: "", detect_profile: "",
  logging: {}, rulesets: ["emerging-scan.rules"], policies: [], user_rules: [], overrides: [], probes: [], observe_seconds: 180, target_host_ids: ["h1"], target_group_ids: [], token_set: false,
  created_at: "2026-12-01T00:00:00Z", updated_at: "2026-12-01T00:00:00Z", effective_host_ids: ["h1"], workflow_state: "draft", workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 },
  schedule: {}, waves: [], deployments: [], ...over,
});
const deployment = (over: Record<string, unknown> = {}) => ({ host_id: "h1", host_name: "fw-a", status: "success", message: null, revert_deadline: null, confirmed_at: null,
  observe_state: "passed", observe_reason: null, observe_elapsed: 120, observe_seconds: 120, ...over });
const plan = (changes: unknown[], warnings: unknown[] = []) => ({
  token: "t".repeat(64), can_deploy: true, warnings,
  hosts: [{ host_id: "h1", host_name: "fw-a", action: "update", status: null, message: null, observe_state: null, can_remove: false, can_retry_rollback: false, changes }],
});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }),
    listIdsProfiles: () => Promise.resolve(profiles),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw-a" }, { id: "h2", name: "fw-b" }]),
    listGroups: () => Promise.resolve([]),
    listIdsRollouts: () => Promise.resolve({ jobs: [] }),
    createIdsRollout: (...a: unknown[]) => rollout(...a),
    previewIdsProfile: () => Promise.resolve(plan([
      { field: "interfaces", before: ["lan"], after: ["lan", "opt1"] },
      { field: "schedule", before: null, after: { enabled: true, hour: 4, minute: 15 } },
      { field: "user_rules", before: [], after: [{ key: "rule-1", description: "U2 lab alert", enabled: true, source: "192.0.2.10", destination: "203.0.113.20", fingerprint: "", action: "alert", bypass: false }] },
      { field: "logging", before: { syslog: false }, after: {} },
      { field: "homenet", before: null, after: [] },
    ], [{ code: "removal_leftovers", params: {} }, { code: "ips_mode", params: {} }])),
    idsTargetCheck: () => checkAnswer(),
    removeIdsDeployment: (...a: unknown[]) => removeDeployment(...a),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: toast }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push, replace: push }), useParams: () => ({ id: "p1" }), usePathname: () => "/ids/profiles" }));

import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { Deployments } from "@/components/ids/Deployments";
import { IdsReview } from "@/components/ids/IdsReview";
import IdsProfilePage from "@/app/ids/profiles/[id]/page";
import IdsProfilesPage from "@/app/ids/profiles/page";
import type { IdsProfile } from "@/lib/api";

beforeEach(() => {
  forgetPermissions(); resetApprovalStore();
  held = ["hosts.read", "ids.write", "ids.deploy"];
  profiles = [profile()];
  checkAnswer = () => Promise.resolve({ hosts: [{ host_id: "h1", host_name: "fw-a", status: "ok", blocks: [], risks: [], warnings: [] }] });
  for (const f of [removeDeployment, toast, push, rollout]) f.mockReset();
  removeDeployment.mockResolvedValue(profile());
});

describe("U2 review dialog", () => {
  const open = () => render(<IdsReview profile={profile() as unknown as IdsProfile} onClose={() => {}} onChanged={() => {}} />);

  it("shows words in the table (no raw JSON), leaves out rows that read the same and the removal warning of a roll-out", async () => {
    open();
    const table = await screen.findByRole("table");
    const text = table.textContent ?? "";
    expect(text).toContain("lan");
    expect(text).toContain("ids.value.scheduleDaily");
    expect(text).not.toMatch(/[{}\[\]"]/);
    expect(text).not.toContain("rule-1");
    expect(within(table).getAllByRole("row")).toHaveLength(1 + 3);                 // header + interfaces, schedule, user rules; logging {syslog:false} -> {} is a field the profile does not manage and homenet null -> [] reads the same: both are left out
    expect(screen.getByText("ids.preview.ips_mode")).toBeInTheDocument();
    expect(screen.queryByText("ids.preview.removal_leftovers")).toBeNull();
  });

  it("shows the changes at once and says the firewall is being checked until the live check has answered (no endless 'Loading')", async () => {
    let answer!: (v: unknown) => void;
    checkAnswer = () => new Promise((resolve) => { answer = resolve; });
    open();
    expect(await screen.findByRole("table")).toBeInTheDocument();
    expect(screen.getByText("ids.review.checking")).toBeInTheDocument();
    expect(screen.queryByText("common.loading")).toBeNull();
    expect(screen.getByRole("button", { name: "review.deployNow" })).toBeDisabled();
    answer({ hosts: [{ host_id: "h1", host_name: "fw-a", status: "ok", blocks: [], risks: [], warnings: [] }] });
    await waitFor(() => expect(screen.queryByText("ids.review.checking")).toBeNull());
    await waitFor(() => expect(screen.getByRole("button", { name: "review.deployNow" })).toBeEnabled());
  });
});

describe("U2 deployments: Undo is one step, Stop managing has two ways", () => {
  const show = (deployments: unknown[]) => render(<Deployments profile={profile({ deployments }) as unknown as IdsProfile} onChanged={() => {}} />);

  it("hides Undo after an undo and says why", async () => {
    show([deployment({ undone: true })]);
    expect(await screen.findByTestId("ids-undone-fw-a")).toHaveTextContent("ids.deployments.undone");
    expect(screen.queryByRole("button", { name: "ids.deployments.undo" })).toBeNull();
    expect(screen.getByRole("button", { name: "ids.deployments.remove" })).toBeEnabled();
  });

  it("offers no 'Take back now' for an error that was taken back already", async () => {
    show([deployment({ status: "error", revert_deadline: null, message: "x (rolled back)" })]);
    await screen.findByTestId("ids-deployment-fw-a");
    expect(screen.queryByRole("button", { name: "ids.deployments.revertNow" })).toBeNull();
  });

  it("asks keep or original and writes the original state back on request", async () => {
    show([deployment()]);
    fireEvent.click(await screen.findByRole("button", { name: "ids.deployments.remove" }));
    const dialog = await screen.findByTestId("ids-release-dialog");
    expect(within(dialog).getByRole("radio", { name: /ids.release.keep/ })).toBeChecked();
    expect(screen.queryByTestId("ids-release-leftovers")).toBeNull();
    fireEvent.click(within(dialog).getByRole("radio", { name: /ids.release.original/ }));
    expect(screen.getByTestId("ids-release-leftovers")).toHaveTextContent("ids.preview.removal_leftovers");
    // the preview token is read just before the call
    removeDeployment.mockResolvedValue(profile());
    fireEvent.click(screen.getByRole("button", { name: "ids.release.confirm" }));
    await waitFor(() => expect(removeDeployment).toHaveBeenCalled());
    expect(removeDeployment.mock.calls[0][0]).toBe("p1");
    expect(removeDeployment.mock.calls[0][1]).toBe("h1");
    expect(removeDeployment.mock.calls[0][3]).toBe("original");
    await waitFor(() => expect(toast).toHaveBeenCalledWith("ids.deployments.done.remove", "success"));
  });

  it("keeps the firewall as it is by default", async () => {
    show([deployment()]);
    fireEvent.click(await screen.findByRole("button", { name: "ids.deployments.remove" }));
    fireEvent.click(await screen.findByRole("button", { name: "ids.release.confirm" }));
    await waitFor(() => expect(removeDeployment).toHaveBeenCalled());
    expect(removeDeployment.mock.calls[0][3]).toBe("keep");
  });

  it("says that the original state is being rolled out when the row is still there (IPS was on before)", async () => {
    removeDeployment.mockResolvedValue(profile({ deployments: [deployment({ status: "pending", observe_state: "running" })] }));
    show([deployment()]);
    fireEvent.click(await screen.findByRole("button", { name: "ids.deployments.remove" }));
    fireEvent.click(await screen.findByRole("radio", { name: /ids.release.original/ }));
    fireEvent.click(screen.getByRole("button", { name: "ids.release.confirm" }));
    await waitFor(() => expect(toast).toHaveBeenCalledWith("ids.deployments.done.restoreStarted", "success"));
  });
});

describe("U2 profile page and list", () => {
  it("names the firewall that is open and where to look", async () => {
    profiles = [profile({ deployments: [deployment({ status: "pending", observe_state: "running" })], workflow_state: "pending" })];
    render(<IdsProfilePage />);
    const box = await screen.findByTestId("ids-open-locked");
    expect(box).toHaveTextContent("ids.editor.openLocked");
    expect(box).toHaveTextContent("ids.editor.openFirewall");
    fireEvent.click(within(box).getByRole("button", { name: "ids.editor.openShow" }));
    expect(await screen.findByTestId("ids-deployment-fw-a")).toBeInTheDocument();
  });

  it("starts a roll-out in waves from the header when the profile has several firewalls", async () => {
    profiles = [profile({ effective_host_ids: ["h1", "h2"] })];
    rollout.mockResolvedValue({ id: "j9" });
    render(<IdsProfilePage />);
    fireEvent.click(await screen.findByRole("button", { name: "ids.editor.planWaves" }));
    await waitFor(() => expect(rollout).toHaveBeenCalledWith("p1"));
    await waitFor(() => expect(push).toHaveBeenCalledWith("/ids/rollouts?job=j9"));
  });

  it("explains why Delete is off while firewalls follow the profile", async () => {
    profiles = [profile({ deployments: [deployment()] })];
    render(<IdsProfilePage />);
    expect(await screen.findByRole("button", { name: "ids.editor.delete" })).toBeDisabled();
  });

  it("lists what is wrong with a user rule before saving: where and why", async () => {
    profiles = [profile({ user_rules: [{ key: "rule-1", description: "r", enabled: true, source: "999.1.1.1/99", destination: "", fingerprint: "", action: "alert", bypass: false }] })];
    render(<IdsProfilePage />);
    const box = await screen.findByTestId("ids-problems");
    expect(box).toHaveTextContent("user_rules 1 (source)");      // t() echoes keys here: the words of the field come from the catalog (idsU2.test.ts)
    expect(box).toHaveTextContent("address");
    expect(screen.getByRole("button", { name: "ids.editor.save" })).toBeDisabled();
  });

  it("says in the list how many firewalls are not up to date when a part is rolled out", async () => {
    profiles = [profile({ workflow_state: "draft", deployments: [deployment()], workflow_counts: { targets: 2, active_targets: 2, changes: 1, pending: 0, errors: 0, retained: 0 } }),
      profile({ id: "p2", name: "Fresh", workflow_state: "draft" })];
    render(<IdsProfilesPage />);
    expect(await screen.findByTestId("ids-profile-Edge IDS")).toHaveTextContent("ids.state.draftPartial");
    expect(screen.getByTestId("ids-profile-Fresh")).toHaveTextContent("ids.state.draft");
    expect(screen.getByTestId("ids-profile-Fresh")).not.toHaveTextContent("draftPartial");
  });
});
