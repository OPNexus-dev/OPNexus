import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

let held: string[];
const confirmNow = vi.fn();
const revert = vi.fn();
const undo = vi.fn();
const adopt = vi.fn();
const push = vi.fn();
const profile = (over: Record<string, unknown> = {}) => ({
  id: "p1", config_key: "ids1", name: "Edge IDS", description: "", enabled: true, mode: "ids", ips_engine: "netmap", interfaces: ["lan"], promisc: false, homenet: [], mpm_algo: "", detect_profile: "",
  logging: {}, rulesets: ["emerging-scan.rules"], policies: [], user_rules: [], overrides: [], probes: [], observe_seconds: 180, target_host_ids: ["h1"], target_group_ids: [], token_set: false,
  created_at: "2026-12-01T00:00:00Z", updated_at: "2026-12-01T00:00:00Z", effective_host_ids: ["h1"], workflow_state: "draft", workflow_counts: {}, deployments: [], ...over,
});
const deployment = (over: Record<string, unknown> = {}) => ({ host_id: "h1", host_name: "fw-a", status: "pending", message: null, revert_deadline: null, confirmed_at: null,
  observe_state: "running", observe_reason: null, observe_elapsed: 30, observe_seconds: 120, ...over });
let profiles: unknown[];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }),
    listIdsProfiles: () => Promise.resolve(profiles),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw-a" }]),
    listGroups: () => Promise.resolve([]),
    confirmIdsProfile: (...a: unknown[]) => confirmNow(...a),
    revertIdsNow: (...a: unknown[]) => revert(...a),
    undoIdsDeployment: (...a: unknown[]) => undo(...a),
    adoptIdsProfile: (...a: unknown[]) => adopt(...a),
    previewIdsProfile: () => Promise.resolve({ token: "tok", hosts: [], warnings: [], can_deploy: false }),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push, replace: push }), useParams: () => ({ id: "p1" }), usePathname: () => "/ids/profiles" }));

import { forgetPermissions } from "@/lib/usePermissions";
import { resetApprovalStore } from "@/lib/approval";
import { Deployments } from "@/components/ids/Deployments";
import IdsProfilesPage from "@/app/ids/profiles/page";
import IdsProfilePage from "@/app/ids/profiles/[id]/page";
import type { IdsProfile } from "@/lib/api";

beforeEach(() => {
  forgetPermissions(); resetApprovalStore();
  held = ["hosts.read", "ids.write", "ids.deploy"];
  profiles = [profile()];
  for (const f of [confirmNow, revert, undo, adopt, push]) f.mockReset();
  confirmNow.mockResolvedValue(profile());
  revert.mockResolvedValue(profile());
  undo.mockResolvedValue(profile());
});

describe("Deployments", () => {
  it("shows the progress of the check and offers no confirmation before it passed", async () => {
    render(<Deployments profile={profile({ deployments: [deployment()] }) as unknown as IdsProfile} onChanged={() => {}} />);
    expect(await screen.findByTestId("ids-progress-fw-a")).toBeInTheDocument();
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "25");
    expect(screen.getByRole("button", { name: "ids.deployments.confirm" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "ids.deployments.revertNow" })).toBeEnabled();
  });

  it("confirms once the check has passed", async () => {
    render(<Deployments profile={profile({ deployments: [deployment({ observe_state: "passed" })] }) as unknown as IdsProfile} onChanged={() => {}} />);
    const button = await screen.findByRole("button", { name: "ids.deployments.confirm" });
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    await waitFor(() => expect(confirmNow).toHaveBeenCalledWith("p1", "h1"));
  });

  it("takes a change back at once after the question", async () => {
    render(<Deployments profile={profile({ deployments: [deployment()] }) as unknown as IdsProfile} onChanged={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "ids.deployments.revertNow" }));
    await waitFor(() => expect(revert).toHaveBeenCalledWith("p1", "h1"));
  });

  it("undoes a confirmed change through the approval guard with the current preview token (it is a roll-out, not an instant way back)", async () => {
    render(<Deployments profile={profile({ deployments: [deployment({ status: "success" })] }) as unknown as IdsProfile} onChanged={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "ids.deployments.undo" }));
    await waitFor(() => expect(undo).toHaveBeenCalledWith("p1", "h1", "tok"));
  });

  it("locks the ways back for an account without the right and says which one", async () => {
    held = ["hosts.read"];
    render(<Deployments profile={profile({ deployments: [deployment({ status: "success" })] }) as unknown as IdsProfile} onChanged={() => {}} />);
    expect(await screen.findAllByRole("group", { name: "permissionLock.label" })).not.toHaveLength(0);
    expect(screen.getByRole("button", { name: "ids.deployments.undo" })).toBeDisabled();
  });
});

describe("IDS profile list", () => {
  it("lists the profiles with their mode and the counts", async () => {
    render(<IdsProfilesPage />);
    expect(await screen.findByTestId("ids-profile-Edge IDS")).toBeInTheDocument();
    expect(screen.getByText("ids.mode.ids")).toBeInTheDocument();
  });

  it("locks New and Adopt without ids.write and names the permission", async () => {
    held = ["hosts.read"];
    render(<IdsProfilesPage />);
    expect(await screen.findAllByRole("group", { name: "permissionLock.label" })).toHaveLength(2);
    expect(screen.getByRole("button", { name: "ids.profiles.new" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "ids.profiles.adopt" })).toBeDisabled();
  });

  it("adopts a firewall under a name", async () => {
    adopt.mockResolvedValue(profile({ id: "p9" }));
    render(<IdsProfilesPage />);
    const open = await screen.findByRole("button", { name: "ids.profiles.adopt" });
    await waitFor(() => expect(open).toBeEnabled());
    fireEvent.click(open);
    fireEvent.change(await screen.findByRole("textbox"), { target: { value: "Adopted" } });
    fireEvent.click(screen.getAllByRole("button", { name: "ids.profiles.adopt" }).at(-1)!);
    await waitFor(() => expect(adopt).toHaveBeenCalledWith("h1", "Adopted"));
    await waitFor(() => expect(push).toHaveBeenCalledWith("/ids/profiles/p9"));
  });
});

describe("IDS profile editor", () => {
  it("shows the sections as tabs and locks editing while a rollout is watched", async () => {
    profiles = [profile({ deployments: [deployment()], workflow_state: "pending" })];
    render(<IdsProfilePage />);
    expect(await screen.findByRole("tab", { name: "ids.section.policies" })).toBeInTheDocument();
    expect(await screen.findByText("ids.editor.openLocked")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "ids.editor.rollout" })).toBeDisabled();
  });

  it("adds a policy and a signature adjustment in their sections", async () => {
    render(<IdsProfilePage />);
    fireEvent.click(await screen.findByRole("tab", { name: "ids.section.policies" }));
    fireEvent.click(await screen.findByRole("button", { name: "ids.editor.addPolicy" }));
    expect(await screen.findByTestId("ids-policy-policy-1")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "ids.section.rules" }));
    fireEvent.click(await screen.findByRole("button", { name: "ids.editor.addOverride" }));
    expect(await screen.findByTestId("ids-override-0")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "ids.editor.save" })).toBeEnabled();
  });

  it("carries the lock on Save and Roll out without the rights", async () => {
    held = ["hosts.read"];
    render(<IdsProfilePage />);
    expect(await screen.findAllByRole("group", { name: "permissionLock.label" })).not.toHaveLength(0);
    expect(screen.getByRole("button", { name: "ids.editor.save" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "ids.editor.rollout" })).toBeDisabled();
  });
});
