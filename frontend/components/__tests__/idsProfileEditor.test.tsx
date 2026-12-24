import { configure, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useState } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

let held: string[];
let askAnswer = true;
const push = vi.fn();
const confirmAsk = vi.fn();
const setToken = vi.fn();
const forgetToken = vi.fn();
const rulesNow = vi.fn();
const planCall = vi.fn();
const createJob = vi.fn();
const listJobs = vi.fn();
const properties = vi.fn();
let profiles: unknown[];

const profile = (over: Record<string, unknown> = {}) => ({
  id: "p1", config_key: "ids1", name: "Edge IDS", description: "", enabled: true, mode: "ids", ips_engine: "netmap", interfaces: ["lan"], promisc: false, homenet: [], mpm_algo: "", detect_profile: "",
  logging: {}, rulesets: ["emerging-scan.rules"], policies: [], user_rules: [], overrides: [], probes: [], observe_seconds: 180, target_host_ids: ["h1", "h2"], target_group_ids: [], token_set: false,
  schedule: { enabled: true, hour: 3, minute: 0, stagger_minutes: 10, canary_earlier_hours: 2 }, waves: [],
  created_at: "2026-12-01T00:00:00Z", updated_at: "2026-12-01T00:00:00Z", effective_host_ids: ["h1", "h2"], workflow_state: "draft", workflow_counts: {}, deployments: [], ...over,
});
const deployment = (over: Record<string, unknown> = {}) => ({ host_id: "h1", host_name: "fw-a", status: "success", message: null, revert_deadline: null, confirmed_at: null,
  observe_state: null, observe_reason: null, observe_elapsed: null, observe_seconds: null, ...over });
const hosts = [{ id: "h1", name: "fw-a", cluster_name: "ha-1" }, { id: "h2", name: "fw-b", cluster_name: "ha-1" }, { id: "h3", name: "fw-c", cluster_name: null }];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }),
    listIdsProfiles: () => Promise.resolve(profiles),
    listHosts: () => Promise.resolve(hosts),
    listGroups: () => Promise.resolve([{ id: "g1", name: "Edge", description: "", host_ids: ["h1", "h2"] }]),
    idsDownloadPlan: (...a: unknown[]) => planCall(...a),
    idsHostProperties: (...a: unknown[]) => properties(...a),
    setIdsToken: (...a: unknown[]) => setToken(...a),
    forgetIdsToken: (...a: unknown[]) => forgetToken(...a),
    idsRulesUpdate: (...a: unknown[]) => rulesNow(...a),
    createIdsRollout: (...a: unknown[]) => createJob(...a),
    listIdsRollouts: (...a: unknown[]) => listJobs(...a),
    previewIdsProfile: () => Promise.resolve({ token: "tok", hosts: [], warnings: [], can_deploy: false }),
    idsProfileRevisions: () => Promise.resolve([]),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => confirmAsk }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push, replace: push }), useParams: () => ({ id: "p1" }), usePathname: () => "/ids/profiles/p1" }));

import IdsProfilePage from "@/app/ids/profiles/[id]/page";
import { Deployments } from "@/components/ids/Deployments";
import { DownloadPlanCard, TokenCard } from "@/components/ids/DownloadPlan";
import { WavesEditor } from "@/components/ids/WavesEditor";
import { resetApprovalStore } from "@/lib/approval";
import type { DeviceGroup, Host, IdsProfile, IdsProfileCreate, IdsWave } from "@/lib/api";
import { emptyIdsProfile } from "@/lib/ids";
import { forgetPermissions } from "@/lib/usePermissions";

const plan = (over: Record<string, unknown> = {}) => ({
  managed: true, schedule: {}, token_set: false, token_property: null, bytes_per_run: 14 * 1024 * 1024,
  rows: [{ host_id: "h1", host_name: "fw-a", canary: true, enabled: true, hour: 1, minute: 0 }, { host_id: "h2", host_name: "fw-b", canary: false, enabled: true, hour: 3, minute: 10 }], ...over,
});

beforeEach(() => {
  forgetPermissions(); resetApprovalStore();
  held = ["hosts.read", "ids.write", "ids.deploy"];
  askAnswer = true;
  profiles = [profile()];
  for (const f of [push, confirmAsk, setToken, forgetToken, rulesNow, planCall, createJob, listJobs, properties]) f.mockReset();
  confirmAsk.mockImplementation(() => Promise.resolve(askAnswer));
  planCall.mockResolvedValue(plan());
  properties.mockResolvedValue({ host_id: "h1", properties: [{ name: "abuse_ch_token", set: false }, { name: "other.prop", set: true }] });
  setToken.mockResolvedValue(profile({ token_set: true }));
  forgetToken.mockResolvedValue(profile({ token_set: false }));
  listJobs.mockResolvedValue({ jobs: [] });
});

const groups: DeviceGroup[] = [{ id: "g1", name: "Edge", description: "", host_ids: ["h1", "h2"] } as DeviceGroup];
const hostRows = hosts as unknown as Host[];

function Waves({ start = [], base = {} }: { start?: IdsWave[]; base?: Partial<IdsProfileCreate> }) {
  const [waves, setWaves] = useState<IdsWave[]>(start);
  return <WavesEditor value={{ ...emptyIdsProfile(), target_host_ids: ["h1", "h2", "h3"], ...base, waves }} onChange={setWaves} disabled={false} hosts={hostRows} groups={groups} />;
}

describe("waves editor", () => {
  it("says the plan is automatic while there are no waves", () => {
    render(<Waves />);
    expect(screen.getByText("ids.waves.automatic")).toBeInTheDocument();
  });

  it("adds waves with the default soak time of a profile that can drop traffic, picks firewalls, moves and removes", () => {
    render(<Waves base={{ mode: "ips" }} />);
    fireEvent.click(screen.getByRole("button", { name: "ids.waves.add" }));
    fireEvent.click(screen.getByRole("button", { name: "ids.waves.add" }));
    const first = screen.getByTestId("ids-wave-0");
    expect(within(first).getByRole("spinbutton")).toHaveValue(30);
    fireEvent.click(within(first).getByLabelText("fw-a"));
    fireEvent.click(within(screen.getByTestId("ids-wave-1")).getByLabelText("fw-b"));
    expect(within(screen.getByTestId("ids-wave-0")).getByLabelText("fw-a")).toBeChecked();
    fireEvent.click(screen.getAllByRole("button", { name: "ids.waves.down" })[0]);
    expect(within(screen.getByTestId("ids-wave-0")).getByLabelText("fw-b")).toBeChecked();
    fireEvent.click(screen.getAllByRole("button", { name: "ids.waves.remove" })[1]);
    expect(screen.queryByTestId("ids-wave-1")).toBeNull();
  });

  it("an IDS profile starts a wave with no waiting time", () => {
    render(<Waves />);
    fireEvent.click(screen.getByRole("button", { name: "ids.waves.add" }));
    expect(within(screen.getByTestId("ids-wave-0")).getByRole("spinbutton")).toHaveValue(0);
  });

  it("allows at most ten waves", () => {
    render(<Waves start={Array.from({ length: 10 }, (_, i) => ({ label: `W${i}`, host_ids: ["h1"], group_ids: [], soak_minutes: 0 }))} />);
    expect(screen.getByRole("button", { name: "ids.waves.add" })).toBeDisabled();
  });

  it("warns when a firewall is in two waves and when a profile that can drop traffic has no single canary", () => {
    render(<Waves base={{ mode: "ips" }} start={[{ label: "A", host_ids: ["h1", "h2"], group_ids: [], soak_minutes: 30 }, { label: "B", host_ids: [], group_ids: ["g1"], soak_minutes: 0 }]} />);
    expect(screen.getByRole("alert")).toHaveTextContent("ids.waves.overlap");
    expect(screen.getByText("ids.waves.canaryRequired")).toBeInTheDocument();
  });
});

describe("download plan card", () => {
  const form = (over: Record<string, unknown> = {}) => ({ ...emptyIdsProfile(), target_host_ids: ["h1", "h2"], schedule: { enabled: true, hour: 3, minute: 0, stagger_minutes: 10, canary_earlier_hours: 2 }, ...over }) as IdsProfileCreate;
  const card = (value: IdsProfileCreate, onChange = vi.fn(), stored: unknown = profile()) => render(<DownloadPlanCard value={value} onChange={onChange} disabled={false} profile={stored as IdsProfile | null} firstHostId="h1" />);

  it("shows the time of each firewall with the canary marked and the estimate of one run", async () => {
    card(form());
    const times = await screen.findByTestId("ids-plan-times");
    expect(within(times).getByTestId("ids-plan-row-fw-a")).toHaveTextContent("01:00");
    expect(within(times).getByTestId("ids-plan-row-fw-a")).toHaveTextContent("ids.plan.canary");
    expect(within(times).getByTestId("ids-plan-row-fw-b")).toHaveTextContent("03:10");
    expect(within(times).getByTestId("ids-plan-estimate")).toHaveTextContent("ids.plan.estimate");
    expect(planCall).toHaveBeenCalledWith("p1");
  });

  it("the switch turns the managed schedule on with its defaults and off to an empty one", () => {
    const onChange = vi.fn();
    card(form({ schedule: {} }), onChange);
    fireEvent.click(screen.getByLabelText("ids.plan.manage"));
    expect(onChange).toHaveBeenCalledWith({ schedule: { enabled: true, hour: 3, minute: 0, stagger_minutes: 10, canary_earlier_hours: 2 } });
    onChange.mockReset();
    card(form(), onChange);
    fireEvent.click(screen.getAllByLabelText("ids.plan.manage").at(-1)!);
    expect(onChange).toHaveBeenCalledWith({ schedule: {} });
  });

  it("changes hour and minute and offers the property names of the first firewall for the token", async () => {
    const onChange = vi.fn();
    card(form(), onChange);
    fireEvent.change(screen.getByLabelText("ids.plan.hour"), { target: { value: "4" } });
    expect(onChange).toHaveBeenCalledWith({ schedule: expect.objectContaining({ hour: 4 }) });
    await waitFor(() => expect(screen.getAllByLabelText("ids.plan.tokenProperty").some((e) => e.tagName === "SELECT")).toBe(true));
    const select = screen.getAllByLabelText("ids.plan.tokenProperty").find((e) => e.tagName === "SELECT")!;
    expect(within(select).getAllByRole("option").map((o) => o.textContent)).toEqual(["ids.plan.noProperty", "abuse_ch_token", "other.prop"]);
    fireEvent.change(select, { target: { value: "abuse_ch_token" } });
    expect(onChange).toHaveBeenCalledWith({ schedule: expect.objectContaining({ token_property: "abuse_ch_token" }) });
    expect(properties).toHaveBeenCalledWith("h1");
  });

  it("falls back to a text field when the firewall names no property", async () => {
    properties.mockResolvedValue({ host_id: "h1", properties: [] });
    card(form());
    await waitFor(() => expect(properties).toHaveBeenCalled());
    expect(screen.getAllByLabelText("ids.plan.tokenProperty").some((e) => e.tagName === "INPUT")).toBe(true);
    expect(screen.getAllByLabelText("ids.plan.tokenProperty").some((e) => e.tagName === "SELECT")).toBe(false);
  });

  it("does not manage anything and shows no times without a schedule", async () => {
    planCall.mockResolvedValue(plan({ managed: false, rows: [] }));
    card(form({ schedule: {} }));
    expect(screen.getByText("ids.plan.notManaged")).toBeInTheDocument();
    await waitFor(() => expect(planCall).toHaveBeenCalled());
    expect(screen.queryByTestId("ids-plan-times")).toBeNull();
  });
});

describe("download token card", () => {
  const token = "s3cretTOKEN-value-1234";
  const card = (stored: unknown = profile()) => render(<TokenCard profile={stored as IdsProfile | null} onProfile={onProfile} />);
  const onProfile = vi.fn();
  beforeEach(() => onProfile.mockReset());

  it("is a password field; saving sends the token once, clears the field and never shows it again", async () => {
    card();
    const field = document.querySelector("input[type=password]") as HTMLInputElement;
    expect(field.type).toBe("password");
    expect(screen.getByTestId("ids-token-state")).toHaveTextContent("ids.token.notSet");
    const save = screen.getByRole("button", { name: "ids.token.save" });
    expect(save).toBeDisabled();
    fireEvent.change(field, { target: { value: "short" } });
    expect(save).toBeDisabled();
    fireEvent.change(field, { target: { value: "has space in it 123" } });
    expect(save).toBeDisabled();
    fireEvent.change(field, { target: { value: token } });
    await waitFor(() => expect(save).toBeEnabled());
    fireEvent.click(save);
    await waitFor(() => expect(setToken).toHaveBeenCalledWith("p1", token));
    await waitFor(() => expect(field.value).toBe(""));
    expect(screen.queryByDisplayValue(token)).toBeNull();
    expect(document.body.textContent).not.toContain(token);
    expect(onProfile).toHaveBeenCalledWith(expect.objectContaining({ token_set: true }));
  });

  it("clears the field also when saving failed, and never prints the token in the error", async () => {
    setToken.mockRejectedValue(Object.assign(new Error("x"), { code: "IDS_TOKEN_INVALID" }));
    card();
    const field = document.querySelector("input[type=password]") as HTMLInputElement;
    fireEvent.change(field, { target: { value: token } });
    fireEvent.click(screen.getByRole("button", { name: "ids.token.save" }));
    await waitFor(() => expect(field.value).toBe(""));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(document.body.textContent).not.toContain(token);
  });

  it("says a token is set and forgets it after the question", async () => {
    card(profile({ token_set: true }));
    expect(screen.getByTestId("ids-token-state")).toHaveTextContent("ids.token.isSet");
    fireEvent.click(screen.getByRole("button", { name: "ids.token.forget" }));
    await waitFor(() => expect(forgetToken).toHaveBeenCalledWith("p1"));
    expect(confirmAsk).toHaveBeenCalled();
  });

  it("does not forget when the question is declined", async () => {
    askAnswer = false;
    card(profile({ token_set: true }));
    fireEvent.click(screen.getByRole("button", { name: "ids.token.forget" }));
    await waitFor(() => expect(confirmAsk).toHaveBeenCalled());
    expect(forgetToken).not.toHaveBeenCalled();
  });

  it("carries the lock without ids.write", async () => {
    held = ["hosts.read"];
    card();
    expect(await screen.findAllByRole("group", { name: "permissionLock.label" })).not.toHaveLength(0);
    expect(screen.getByRole("button", { name: "ids.token.save" })).toBeDisabled();
  });

  it("asks to save the profile first while it is new", () => {
    card(null);
    expect(screen.getByText("ids.token.saveFirst")).toBeInTheDocument();
    expect(document.querySelector("input[type=password]")).toBeNull();
  });
});

describe("profile editor: tabs and the roll-out in waves", () => {
  it("the rule set tab has three cards: rule sets, download plan, token", async () => {
    render(<IdsProfilePage />);
    fireEvent.click(await screen.findByRole("tab", { name: "ids.section.rulesets" }));
    await screen.findByTestId("ids-download-plan");
    expect(screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent)).toEqual(["ids.editor.rulesets", "ids.plan.title", "ids.token.title"]);
  });

  it("the targets tab has three cards (targets with waves, watching, firewalls) and offers to plan a roll-out in waves", async () => {
    createJob.mockResolvedValue({ id: "j9" });
    render(<IdsProfilePage />);
    fireEvent.click(await screen.findByRole("tab", { name: "ids.section.targets" }));
    await screen.findByTestId("ids-waves");
    expect(screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent)).toEqual(["ids.editor.targetsAndWaves", "ids.editor.watching", "ids.editor.deployments"]);
    const button = screen.getByRole("button", { name: "ids.editor.planWaves" });
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    await waitFor(() => expect(createJob).toHaveBeenCalledWith("p1"));
    await waitFor(() => expect(push).toHaveBeenCalledWith("/ids/rollouts?job=j9"));
  });

  it("does not offer a roll-out in waves for a single firewall, and locks it without ids.write", async () => {
    profiles = [profile({ effective_host_ids: ["h1"], target_host_ids: ["h1"] })];
    render(<IdsProfilePage />);
    fireEvent.click(await screen.findByRole("tab", { name: "ids.section.targets" }));
    await screen.findByTestId("ids-waves");
    expect(screen.queryByRole("button", { name: "ids.editor.planWaves" })).toBeNull();
  });

  it("RV30: plans no waves while every target already follows the profile (and none was taken back)", async () => {
    profiles = [profile({ workflow_state: "synced" })];
    render(<IdsProfilePage />);
    fireEvent.click(await screen.findByRole("tab", { name: "ids.section.targets" }));
    await screen.findByTestId("ids-waves");
    expect(screen.getByRole("button", { name: "ids.editor.planWaves" })).toBeDisabled();
  });

  it("locks planning without ids.write", async () => {
    held = ["hosts.read", "ids.deploy"];
    render(<IdsProfilePage />);
    fireEvent.click(await screen.findByRole("tab", { name: "ids.section.targets" }));
    await screen.findAllByRole("group", { name: "permissionLock.label" });
    expect(screen.getByRole("button", { name: "ids.editor.planWaves" })).toBeDisabled();
  });

  it("shuts Save while a firewall is in two waves", async () => {
    profiles = [profile({ waves: [{ label: "A", host_ids: ["h1"], group_ids: [], soak_minutes: 0 }, { label: "B", host_ids: ["h1", "h2"], group_ids: [], soak_minutes: 0 }] })];
    render(<IdsProfilePage />);
    fireEvent.click(await screen.findByRole("tab", { name: "ids.section.targets" }));
    await screen.findByTestId("ids-waves");
    fireEvent.click(screen.getByRole("tab", { name: "ids.section.general" }));
    fireEvent.change(await screen.findByDisplayValue("Edge IDS"), { target: { value: "Edge IDS 2" } });
    expect(screen.getByRole("button", { name: "ids.editor.save" })).toBeDisabled();
    expect(screen.getByRole("alert")).toHaveTextContent("ids.editor.problems");
  });
});

describe("deployments: roll-back sentence, wave and load the rules now", () => {
  const show = (deployments: unknown[], extra: Record<string, unknown> = {}) => render(<Deployments profile={profile({ deployments }) as unknown as IdsProfile} hosts={hostRows} jobs={{ j1: 3 }} onChanged={() => {}} {...extra} />);

  it("builds its own sentence for a change that was taken back and does not show the English message", async () => {
    show([deployment({ status: "reverted", message: "Rolled back because nobody confirmed", rolled_back_reason: "expired", rolled_back_at: "2026-12-01T10:30:00Z" })]);
    const sentence = await screen.findByTestId("ids-rolled-back-fw-a");
    expect(sentence).toHaveTextContent("ids.rolledBack.expired");
    expect(screen.queryByText(/Rolled back because/)).toBeNull();
  });

  it("falls back to the server message when there is no reason", async () => {
    show([deployment({ status: "error", message: "something broke" })]);
    expect(await screen.findByText("something broke")).toBeInTheDocument();
  });

  it("names the wave and links to the roll-out", async () => {
    show([deployment({ job_id: "j1", wave: 1 })]);
    const line = await screen.findByTestId("ids-wave-fw-a");
    expect(within(line).getByRole("link")).toHaveAttribute("href", "/ids/rollouts?job=j1");
    expect(line).toHaveTextContent("ids.deployments.waveOf");
  });

  it("loads the rules on a firewall after the question and shows the result", async () => {
    rulesNow.mockResolvedValue({ host_id: "h1", host_name: "fw-a", ok: true, state: "passed", reason: null, detail: null, downloaded: true, suggest_previous_revision: false });
    show([deployment()]);
    fireEvent.click(await screen.findByRole("button", { name: "ids.rulesNow.button" }));
    await waitFor(() => expect(rulesNow).toHaveBeenCalledWith("h1"));
    expect(confirmAsk).toHaveBeenCalledWith("ids.rulesNow.ask", { danger: true });
    expect((await screen.findByTestId("ids-rules-result")).textContent).toContain("ids.rulesNow.done");
  });

  it("says so when the firewall answered OK but no rule file changed (no internet)", async () => {
    rulesNow.mockResolvedValue({ host_id: "h1", host_name: "fw-a", ok: true, state: "unverified", reason: null, detail: null, downloaded: false, suggest_previous_revision: false });
    show([deployment()]);
    fireEvent.click(await screen.findByRole("button", { name: "ids.rulesNow.button" }));
    const result = await screen.findByTestId("ids-rules-result");
    expect(result.textContent).toContain("ids.rulesNow.notDownloaded");
    expect(result.textContent).not.toContain("ids.rulesNow.done");
  });

  it("R-C C13: says first that the firewall reports the rules as current when its log says 'same version'", async () => {
    rulesNow.mockResolvedValue({ host_id: "h1", host_name: "fw-a", ok: true, state: "unverified", reason: null, detail: null, downloaded: false, already_current: true, suggest_previous_revision: false });
    show([deployment()]);
    fireEvent.click(await screen.findByRole("button", { name: "ids.rulesNow.button" }));
    const result = await screen.findByTestId("ids-rules-result");
    expect(result.textContent).toContain("ids.rulesNow.alreadyCurrent");
    // S2-E3: the firewall's own answer replaces the generic "either current or no download" text, the two never contradict each other
    expect(result.textContent).not.toContain("ids.rulesNow.notDownloaded");
    expect(result.className).not.toContain("amber");
  });

  it("U-T2 F6: the result line of the rules load is cleared when the card changes state (an undo) or goes away", async () => {
    rulesNow.mockResolvedValue({ host_id: "h1", host_name: "fw-a", ok: true, state: "unverified", reason: null, detail: null, downloaded: false, already_current: true, suggest_previous_revision: false });
    const { rerender } = show([deployment(), deployment({ host_id: "h3", host_name: "fw-c" })]);
    fireEvent.click((await screen.findAllByRole("button", { name: "ids.rulesNow.button" }))[0]);
    expect((await screen.findByTestId("ids-rules-result")).textContent).toContain("ids.rulesNow.alreadyCurrent");
    // the same state again (a reload of the page data): the line stays
    rerender(<Deployments profile={profile({ deployments: [deployment(), deployment({ host_id: "h3", host_name: "fw-c" })] }) as unknown as IdsProfile} hosts={hostRows} jobs={{ j1: 3 }} onChanged={() => {}} />);
    expect(screen.getByTestId("ids-rules-result")).toBeInTheDocument();
    // the card of fw-a goes away after its undo was confirmed: the old line must not stay on screen
    rerender(<Deployments profile={profile({ deployments: [deployment({ host_id: "h3", host_name: "fw-c" })] }) as unknown as IdsProfile} hosts={hostRows} jobs={{ j1: 3 }} onChanged={() => {}} />);
    await waitFor(() => expect(screen.queryByTestId("ids-rules-result")).toBeNull());
  });

  it("does not load anything when the question is declined", async () => {
    askAnswer = false;
    show([deployment()]);
    fireEvent.click(await screen.findByRole("button", { name: "ids.rulesNow.button" }));
    await waitFor(() => expect(confirmAsk).toHaveBeenCalled());
    expect(rulesNow).not.toHaveBeenCalled();
  });

  it("shows the failure with the hint to roll out the previous revision and a way to the history", async () => {
    rulesNow.mockResolvedValue({ host_id: "h1", host_name: "fw-a", ok: false, state: "failed", reason: "suricata_not_running", detail: "exit 1", downloaded: null, suggest_previous_revision: true });
    const history = vi.fn();
    show([deployment()], { onShowHistory: history });
    fireEvent.click(await screen.findByRole("button", { name: "ids.rulesNow.button" }));
    const result = await screen.findByTestId("ids-rules-result");
    await waitFor(() => expect(result).toHaveTextContent("ids.rulesNow.hint"));
    fireEvent.click(within(result).getByRole("button", { name: "ids.rulesNow.openHistory" }));
    expect(history).toHaveBeenCalled();
  });

  it("offers to load the rules on the partner of an HA pair that has no deployment of its own", async () => {
    rulesNow.mockResolvedValue({ host_id: "h2", host_name: "fw-b", ok: true, state: "passed", reason: null, detail: null, downloaded: true, suggest_previous_revision: false });
    show([deployment()]);
    const partner = await screen.findByRole("button", { name: "ids.rulesNow.partnerButton" });
    fireEvent.click(partner);
    await waitFor(() => expect(rulesNow).toHaveBeenCalledWith("h2"));
  });

  it("offers no partner button when the partner has its own row, or the firewall is not in a pair", async () => {
    show([deployment(), deployment({ host_id: "h2", host_name: "fw-b" })]);
    await screen.findByTestId("ids-deployment-fw-a");
    expect(screen.queryByRole("button", { name: "ids.rulesNow.partnerButton" })).toBeNull();
  });

  it("locks loading the rules without ids.deploy", async () => {
    held = ["hosts.read"];
    show([deployment()]);
    expect((await screen.findAllByRole("group", { name: "permissionLock.label" })).length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: "ids.rulesNow.button" })).toBeDisabled();
  });
});
