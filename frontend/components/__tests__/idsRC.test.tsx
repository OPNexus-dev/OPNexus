// 1.47 R-C: IDS editor and deployments (re-test R2): C1 a ping check has no port, C5 an empty Hour stays empty, C7 Undo stays busy until the card changes, C11 "Save draft" enables while typing.
import { configure, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useState } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

const undoCall = vi.fn();
const planCall = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: ["hosts.read", "ids.write", "ids.deploy"], read_only: false }),
    idsDownloadPlan: (...a: unknown[]) => planCall(...a),
    idsHostProperties: () => Promise.resolve({ host_id: "h1", properties: [] }),
    previewIdsProfile: () => Promise.resolve({ token: "tok", hosts: [], warnings: [], can_deploy: false }),
    undoIdsDeployment: (...a: unknown[]) => undoCall(...a),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { Deployments } from "@/components/ids/Deployments";
import { DownloadPlanCard } from "@/components/ids/DownloadPlan";
import { ProfileForm } from "@/components/ids/ProfileForm";
import { resetApprovalStore } from "@/lib/approval";
import type { IdsProfile, IdsProfileCreate } from "@/lib/api";
import { emptyIdsProfile, profileProblems } from "@/lib/ids";
import { forgetPermissions } from "@/lib/usePermissions";

beforeEach(() => {
  forgetPermissions(); resetApprovalStore();
  undoCall.mockReset(); planCall.mockReset();
  planCall.mockResolvedValue({ managed: false, schedule: {}, token_set: false, token_property: null, bytes_per_run: 0, rows: [] });
});

function Editor({ start, section, seen }: { start: Partial<IdsProfileCreate>; section: "general" | "targets"; seen: (v: IdsProfileCreate) => void }) {
  const [form, setForm] = useState<IdsProfileCreate>({ ...emptyIdsProfile(), ...start });
  seen(form);
  return <ProfileForm section={section} value={form} onChange={(patch) => setForm((f) => ({ ...f, ...patch }))} disabled={false} hosts={[]} groups={[]} revisions={[]} onRestore={() => {}} />;
}

describe("C1 a watch check that is switched to ping has no port", () => {
  it("drops the port of a tcp check when the type changes to ping, and keeps it while the check is tcp", () => {
    let last!: IdsProfileCreate;
    render(<Editor section="targets" start={{ probes: [{ type: "tcp", target: "192.0.2.1", port: 70000 }] }} seen={(v) => { last = v; }} />);
    expect(screen.getByRole("spinbutton", { name: "ids.field.probePort" })).toHaveValue(70000);
    fireEvent.change(within(screen.getByTestId("ids-probe-0")).getAllByRole("combobox")[0], { target: { value: "ping" } });
    expect(last.probes[0]).toEqual({ type: "ping", target: "192.0.2.1", port: null });
    expect(profileProblems(last)).toEqual([]);
    fireEvent.change(within(screen.getByTestId("ids-probe-0")).getAllByRole("combobox")[0], { target: { value: "tcp" } });
    expect(last.probes[0].type).toBe("tcp");
    expect(profileProblems(last)).toEqual([{ field: "probes[0].port", reason: "range" }]);
  });

  it("does not report a stale port of a ping check as a problem", () => {
    expect(profileProblems({ ...emptyIdsProfile(), probes: [{ type: "ping", target: "192.0.2.1", port: 70000 }] })).toEqual([]);
  });
});

describe("C5 the Hour field can be emptied while editing", () => {
  function Card({ seen }: { seen: (v: IdsProfileCreate) => void }) {
    const [form, setForm] = useState<IdsProfileCreate>({ ...emptyIdsProfile(), target_host_ids: ["h1"], schedule: { enabled: true, hour: 4, minute: 30, stagger_minutes: 10, canary_earlier_hours: 2 } });
    seen(form);
    return <DownloadPlanCard value={form} onChange={(p) => setForm((f) => ({ ...f, ...p }))} disabled={false} profile={null} firstHostId="h1" />;
  }

  it("keeps an empty box empty (not 0) and reports the hour as a problem until a number is typed", () => {
    let last!: IdsProfileCreate;
    render(<Card seen={(v) => { last = v; }} />);
    const hour = screen.getByRole("spinbutton", { name: "ids.plan.hour" });
    fireEvent.change(hour, { target: { value: "" } });
    expect(screen.getByRole("spinbutton", { name: "ids.plan.hour" })).toHaveValue(null);
    expect(last.schedule?.hour).toBeUndefined();
    expect(profileProblems(last)).toContainEqual({ field: "schedule.hour", reason: "range" });
    fireEvent.change(screen.getByRole("spinbutton", { name: "ids.plan.hour" }), { target: { value: "7" } });
    expect(last.schedule?.hour).toBe(7);
    expect(profileProblems(last)).toEqual([]);
  });
});

describe("C11 Save draft enables while typing in a list box", () => {
  it("hands every typed line to the form at once (no blur needed) and keeps what was typed", () => {
    let last!: IdsProfileCreate;
    render(<Editor section="general" start={{ homenet: [] }} seen={(v) => { last = v; }} />);
    const box = screen.getByRole("textbox", { name: "ids.field.homenet" });
    fireEvent.change(box, { target: { value: "192.0.2.0/24\n" } });
    expect(last.homenet).toEqual(["192.0.2.0/24"]);
    expect(screen.getByRole("textbox", { name: "ids.field.homenet" })).toHaveValue("192.0.2.0/24\n");   // a trailing newline stays: the person is still typing
    fireEvent.change(screen.getByRole("textbox", { name: "ids.field.homenet" }), { target: { value: "192.0.2.0/24\n198.51.100.0/24" } });
    expect(last.homenet).toEqual(["192.0.2.0/24", "198.51.100.0/24"]);
  });
});

describe("C7 Undo stays busy until the card shows the new state", () => {
  const deployment = (over: Record<string, unknown> = {}) => ({ host_id: "h1", host_name: "fw-a", status: "success", message: null, revert_deadline: null, confirmed_at: null,
    observe_state: null, observe_reason: null, observe_elapsed: null, observe_seconds: null, ...over });
  const profile = (deployments: unknown[]) => ({ id: "p1", name: "P", target_host_ids: ["h1"], effective_host_ids: ["h1"], deployments }) as unknown as IdsProfile;

  it("disables the button after the call has returned, until the profile shows the watched state", async () => {
    undoCall.mockResolvedValue(profile([deployment()]));     // the answer still shows the old row: the page has not caught up
    const { rerender } = render(<Deployments profile={profile([deployment()])} onChanged={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "ids.deployments.undo" }));
    await waitFor(() => expect(undoCall).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.getByRole("button", { name: "ids.deployments.undo" })).toBeDisabled());
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.getByRole("button", { name: "ids.deployments.undo" })).toBeDisabled();       // still busy: not clickable a second time
    rerender(<Deployments profile={profile([deployment({ status: "pending", observe_state: "running", observe_elapsed: 1, observe_seconds: 60 })])} onChanged={() => {}} />);
    expect(screen.queryByRole("button", { name: "ids.deployments.undo" })).toBeNull();
  });

  it("is clickable again when the undo failed", async () => {
    undoCall.mockRejectedValue(new Error("boom"));
    render(<Deployments profile={profile([deployment()])} onChanged={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "ids.deployments.undo" }));
    await waitFor(() => expect(undoCall).toHaveBeenCalled());
    await waitFor(() => expect(screen.getByRole("button", { name: "ids.deployments.undo" })).toBeEnabled());
  });
});
