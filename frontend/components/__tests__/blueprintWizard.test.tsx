import "@/test/viewport";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { lang, run } from "@/test/blueprints";

// R20 WP4, the page around the steps: the step follows from the state of the run (so the page can be left and opened again), the bar only
// opens what is reachable, "set up a firewall" starts with a host and a blueprint and ends in a run, and without the right it says so.
const m = vi.hoisted(() => ({
  getBlueprintRun: vi.fn(), abortBlueprintRun: vi.fn(), createBlueprintRun: vi.fn(), listBlueprints: vi.fn(), getBlueprintSchema: vi.fn(), listBlueprintRuns: vi.fn(),
  listHosts: vi.fn(), createHost: vi.fn(), settings: vi.fn(), me: vi.fn(),
}));
const nav = vi.hoisted(() => ({ replace: vi.fn(), push: vi.fn(), search: new URLSearchParams() }));
const confirmAnswer = vi.hoisted(() => ({ value: true, asked: [] as string[] }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ useRouter: () => nav, useSearchParams: () => nav.search, usePathname: () => "/blueprints/run/x" }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => (message: string) => { confirmAnswer.asked.push(message); return Promise.resolve(confirmAnswer.value); } }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/TlsPinControl", () => ({ TlsPinControl: () => null }));
// the steps that have their own tests: here only that the right one is shown
vi.mock("@/components/BlueprintValuesForm", () => ({ BlueprintValuesForm: () => <div data-testid="step-values" /> }));
vi.mock("@/components/BlueprintPreviewStep", () => ({ BlueprintPreviewStep: () => <div data-testid="step-preview" /> }));
vi.mock("@/components/BlueprintRolloutStep", () => ({ BlueprintRolloutStep: () => <div data-testid="step-rollout" /> }));
vi.mock("@/components/BlueprintDoneStep", () => ({ BlueprintDoneStep: () => <div data-testid="step-done" /> }));

import { BlueprintRunWizard, reachableStep } from "@/components/BlueprintRunWizard";
import { forgetPermissions } from "@/lib/usePermissions";

const ALL = ["policy.read", "policy.write", "policy.deploy", "hosts.manage"];
const host = (over: Record<string, unknown> = {}) => ({ id: "h1", name: "fw-new", base_url: "https://10.0.0.1", ...over });
const bp = (id: string, name: string) => ({ id, name, description: `${name} text`, group_ids: [], version: "v", annotations: {}, options: {} });

async function open(id: string, permissions = ALL) {
  m.me.mockResolvedValue({ authenticated: true, username: "admin", permissions });
  const view = render(<BlueprintRunWizard runId={id} />);
  await act(async () => { await new Promise((r) => setTimeout(r, 30)); });
  return view;
}
const stepBar = () => screen.getByRole("navigation", { name: "blueprints.wizard.stepsLabel" });
const barButton = (n: number) => within(stepBar()).getAllByRole("button")[n];

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  nav.replace.mockReset(); nav.search = new URLSearchParams(); confirmAnswer.value = true; confirmAnswer.asked = [];
  forgetPermissions(); setViewport(1280);
  m.settings.mockResolvedValue({ deploy_confirm_window_seconds: 180 });
  m.listHosts.mockResolvedValue([host(), host({ id: "h2", name: "fw-old", base_url: "https://10.0.0.2" })]);
  m.listBlueprints.mockResolvedValue([bp("bp1", "Branch"), bp("bp2", "Kiosk")]);
  m.getBlueprintSchema.mockResolvedValue({ blueprint_id: "bp1", objects: { total: 1, rule: 1 }, unused_annotations: [], version: "v", variables: [
    { name: "IF_LAN", role: true, label: "LAN", help: "", kind: "interface", example: "", required: true, annotated: true, used_by: [] }] });
  m.listBlueprintRuns.mockResolvedValue([]);
});

describe("reachableStep", () => {
  it("is the furthest step the state of the run allows", () => {
    expect(reachableStep(null, null)).toBe(0);
    expect(reachableStep(null, { id: "h", name: "x" })).toBe(1);
    expect(reachableStep(run({ status: "draft" }), null)).toBe(3);
    expect(reachableStep(run({ status: "ready" }), null)).toBe(3);
    for (const s of ["running", "awaiting_confirm", "verifying", "cancelled", "failed"] as const) expect(reachableStep(run({ status: s }), null)).toBe(4);
    expect(reachableStep(run({ status: "succeeded" }), null)).toBe(5);
  });
});

describe("the step follows from the state of the run", () => {
  it.each([
    ["draft", "step-values", "blueprints.stepTitle.values"],
    ["ready", "step-preview", "blueprints.stepTitle.preview"],
    ["running", "step-rollout", "blueprints.stepTitle.rollout"],
    ["awaiting_confirm", "step-rollout", "blueprints.stepTitle.rollout"],
    ["verifying", "step-rollout", "blueprints.stepTitle.rollout"],
    ["failed", "step-rollout", "blueprints.stepTitle.rollout"],
    ["cancelled", "step-rollout", "blueprints.stepTitle.rollout"],
    ["succeeded", "step-done", "blueprints.stepTitle.done"],
  ] as const)("a %s run opens at %s", async (status, testid, title) => {
    m.getBlueprintRun.mockResolvedValue(run({ status }));
    await open("run1");
    expect(screen.getByTestId(testid)).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent(title);
    expect(m.getBlueprintRun).toHaveBeenCalledWith("run1");
  });

  it("shows host and blueprint in the header", async () => {
    m.getBlueprintRun.mockResolvedValue(run({ status: "ready", host_name: "fw-new", blueprint_name: "Branch" }));
    await open("run1");
    expect(screen.getByText(/blueprints.wizard.meta .*fw-new.*Branch/)).toBeInTheDocument();
  });

  it("a run that cannot be loaded says so, with a way back", async () => {
    m.getBlueprintRun.mockRejectedValue({ code: "BLUEPRINT_RUN_NOT_FOUND" });
    await open("nope");
    expect(screen.getByRole("alert")).toHaveTextContent("err:BLUEPRINT_RUN_NOT_FOUND");
    expect(screen.getByRole("link", { name: "blueprints.editor.back" })).toHaveAttribute("href", "/blueprints");
  });
});

describe("the step bar", () => {
  it("up to the preview every step can be opened again, the roll-out and the end not yet", async () => {
    m.getBlueprintRun.mockResolvedValue(run({ status: "draft" }));
    await open("run1");
    for (const n of [0, 1, 2, 3]) expect(barButton(n)).not.toBeDisabled();
    expect(barButton(4)).toBeDisabled();
    expect(barButton(5)).toBeDisabled();
    fireEvent.click(barButton(3));
    expect(screen.getByTestId("step-preview")).toBeInTheDocument();
    fireEvent.click(barButton(2));
    expect(screen.getByTestId("step-values")).toBeInTheDocument();
    fireEvent.click(barButton(0));
    expect(screen.getByText(/blueprints.wizard.hostFixed .*fw-new/)).toBeInTheDocument();
  });

  it("once the roll-out has started nothing before it can be opened again", async () => {
    m.getBlueprintRun.mockResolvedValue(run({ status: "running" }));
    await open("run1");
    for (const n of [0, 1, 2, 3]) expect(barButton(n)).toBeDisabled();
    expect(barButton(5)).toBeDisabled();
    expect(screen.queryByRole("button", { name: "setup.back" })).toBeNull();
  });

  it("Back and Next move between values and preview", async () => {
    m.getBlueprintRun.mockResolvedValue(run({ status: "draft" }));
    await open("run1");
    expect(screen.getByRole("button", { name: "setup.back" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: /setup.next/ }));
    expect(screen.getByTestId("step-preview")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "setup.back" }));
    expect(screen.getByTestId("step-values")).toBeInTheDocument();
  });

  it("moves the focus to the heading of the new step", async () => {
    m.getBlueprintRun.mockResolvedValue(run({ status: "draft" }));
    await open("run1");
    fireEvent.click(barButton(3));
    expect(screen.getByRole("heading", { level: 2 })).toHaveFocus();
  });

  it("on a phone the bar is one line and a menu", async () => {
    setViewport(375);
    m.getBlueprintRun.mockResolvedValue(run({ status: "ready" }));
    await open("run1");
    expect(screen.getByText(/blueprints.wizard.stepOf .*"current":4,"total":6/)).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "blueprints.wizard.stepsMenu" })).toBeInTheDocument();
    expect(stepBar().querySelector("ol")).toBeNull();   // no row of pills that would not fit
  });
});

describe("cancelling a draft", () => {
  async function toFirstStep() {
    m.getBlueprintRun.mockResolvedValue(run({ status: "draft" }));
    await open("run1");
    fireEvent.click(barButton(0));
  }

  it("asks first, then cancels and keeps what was made", async () => {
    m.abortBlueprintRun.mockResolvedValue(run({ status: "cancelled" }));
    await toFirstStep();
    fireEvent.click(screen.getByRole("button", { name: "blueprints.wizard.cancelDraft" }));
    await waitFor(() => expect(m.abortBlueprintRun).toHaveBeenCalledWith("run1", "keep"));
    expect(confirmAnswer.asked[0]).toContain("fw-new");
    await waitFor(() => expect(screen.getByTestId("step-rollout")).toBeInTheDocument());
  });

  it("says no: nothing happens", async () => {
    confirmAnswer.value = false;
    await toFirstStep();
    fireEvent.click(screen.getByRole("button", { name: "blueprints.wizard.cancelDraft" }));
    await act(async () => { await new Promise((r) => setTimeout(r, 20)); });
    expect(m.abortBlueprintRun).not.toHaveBeenCalled();
  });

  it("a running set-up has no such button on the first steps", async () => {
    m.getBlueprintRun.mockResolvedValue(run({ status: "running" }));
    await open("run1");
    expect(screen.queryByRole("button", { name: "blueprints.wizard.cancelDraft" })).toBeNull();
  });
});

describe("without the right to read policies", () => {
  it("says so and loads nothing", async () => {
    await open("run1", ["hosts.read"]);
    expect(screen.getByText("blueprints.forbidden")).toBeInTheDocument();
    expect(m.getBlueprintRun).not.toHaveBeenCalled();
  });
});

describe("/blueprints/run/new", () => {
  it("starts with the firewall; later steps say what is missing", async () => {
    await open("new");
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent("blueprints.stepTitle.firewall");
    expect(screen.getByText("blueprints.host.checklistTitle")).toBeInTheDocument();
    expect(barButton(0)).not.toBeDisabled();
    expect(barButton(1)).toBeDisabled();
    expect(barButton(2)).toBeDisabled();
    expect(m.getBlueprintRun).not.toHaveBeenCalled();
  });

  it("existing firewall, blueprint, continue: creates the run and moves to the values", async () => {
    m.createBlueprintRun.mockResolvedValue(run({ id: "run9", status: "draft" }));
    await open("new");
    fireEvent.click(screen.getByRole("radio", { name: "blueprints.host.modeExisting" }));
    const pick = await screen.findByRole("combobox", { name: /^blueprints\.host\.pick/ });
    expect(within(pick).getAllByRole("option")).toHaveLength(3);
    const use = screen.getByRole("button", { name: "blueprints.host.use" });
    expect(use).toBeDisabled();
    fireEvent.change(pick, { target: { value: "h1" } });
    fireEvent.click(use);
    // now at the blueprint step
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent("blueprints.stepTitle.blueprint");
    const radio = await screen.findByRole("radio", { name: /Kiosk/ });
    const next = screen.getByRole("button", { name: "blueprints.pick.continue" });
    expect(next).toBeDisabled();
    fireEvent.click(radio);
    await waitFor(() => expect(next).toBeEnabled());
    fireEvent.click(next);
    await waitFor(() => expect(m.createBlueprintRun).toHaveBeenCalledWith("h1", "bp2"));
    await waitFor(() => expect(screen.getByTestId("step-values")).toBeInTheDocument());
    expect(nav.replace).toHaveBeenCalledWith("/blueprints/run/run9");
  });

  it("the blueprint chosen on the list is already selected", async () => {
    nav.search = new URLSearchParams("blueprint=bp2");
    await open("new");
    fireEvent.click(screen.getByRole("radio", { name: "blueprints.host.modeExisting" }));
    fireEvent.change(await screen.findByRole("combobox", { name: /^blueprints\.host\.pick/ }), { target: { value: "h1" } });
    fireEvent.click(screen.getByRole("button", { name: "blueprints.host.use" }));
    expect(await screen.findByRole("radio", { name: /Kiosk/ })).toBeChecked();
  });

  it("a new firewall is created with a connection check and then used", async () => {
    m.createHost.mockResolvedValue(host({ id: "h5", name: "fw-five" }));
    await open("new");
    const form = screen.getByRole("form", { name: "blueprints.host.addTitle" });
    const inputs = form.querySelectorAll("input");
    fireEvent.change(inputs[0], { target: { value: " fw-five " } });
    fireEvent.change(inputs[1], { target: { value: "https://10.0.0.5" } });
    fireEvent.change(inputs[2], { target: { value: "KEY" } });
    fireEvent.change(inputs[3], { target: { value: "SECRET" } });
    fireEvent.click(within(form).getByRole("button", { name: "setup.firewall.connect" }));
    await waitFor(() => expect(m.createHost).toHaveBeenCalled());
    expect(m.createHost.mock.calls[0][0]).toMatchObject({ name: "fw-five", base_url: "https://10.0.0.5", api_key: "KEY", api_secret: "SECRET", verify_connection: true, enabled: true, policy_hierarchy_group_id: null });
    await waitFor(() => expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent("blueprints.stepTitle.blueprint"));
  });

  it("a firewall that cannot be reached shows the reason and stays on the step", async () => {
    m.createHost.mockRejectedValue({ code: "HOST_UNREACHABLE" });
    await open("new");
    const form = screen.getByRole("form", { name: "blueprints.host.addTitle" });
    form.querySelectorAll("input").forEach((i) => fireEvent.change(i, { target: { value: "x" } }));
    fireEvent.click(within(form).getByRole("button", { name: "setup.firewall.connect" }));
    expect(await screen.findByText("err:HOST_UNREACHABLE")).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent("blueprints.stepTitle.firewall");
  });

  it("without hosts.manage a new firewall cannot be added", async () => {
    await open("new", ["policy.read", "policy.write"]);
    const form = screen.getByRole("form", { name: "blueprints.host.addTitle" });
    expect(within(form).getByRole("button", { name: "setup.firewall.connect" })).toBeDisabled();
    expect(within(form).getByText("blueprints.noRight")).toBeInTheDocument();
  });

  it("a firewall that already has an open set-up gets a link to it", async () => {
    m.createBlueprintRun.mockRejectedValue({ code: "BLUEPRINT_RUN_ACTIVE" });
    m.listBlueprintRuns.mockResolvedValue([run({ id: "open1", host_id: "h1", status: "running" }), run({ id: "other", host_id: "h2", status: "running" })]);
    await open("new");
    fireEvent.click(screen.getByRole("radio", { name: "blueprints.host.modeExisting" }));
    fireEvent.change(await screen.findByRole("combobox", { name: /^blueprints\.host\.pick/ }), { target: { value: "h1" } });
    fireEvent.click(screen.getByRole("button", { name: "blueprints.host.use" }));
    fireEvent.click(await screen.findByRole("radio", { name: /Branch/ }));
    fireEvent.click(screen.getByRole("button", { name: "blueprints.pick.continue" }));
    expect(await screen.findByText("err:BLUEPRINT_RUN_ACTIVE")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "blueprints.openRun.continue" })).toHaveAttribute("href", "/blueprints/run/open1");
  });

  it("without any blueprint it points to creating one", async () => {
    m.listBlueprints.mockResolvedValue([]);
    await open("new");
    fireEvent.click(screen.getByRole("radio", { name: "blueprints.host.modeExisting" }));
    fireEvent.change(await screen.findByRole("combobox", { name: /^blueprints\.host\.pick/ }), { target: { value: "h1" } });
    fireEvent.click(screen.getByRole("button", { name: "blueprints.host.use" }));
    expect(await screen.findByText("blueprints.pick.none")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "blueprints.new" })).toHaveAttribute("href", "/blueprints/new");
  });
});
