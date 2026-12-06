import "@/test/viewport";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { lang, preview, previewItem, run } from "@/test/blueprints";

// R20 WP4, step "Preview": blockers on top (with the jump to the field), the counters that filter, and the start of the run: a sure finding of the
// check of the FINISHED set-up needs the tick AND the typed name of the firewall, the server's token is sent back, nothing starts from a preview that cannot.
const m = vi.hoisted(() => ({ previewBlueprintRun: vi.fn(), startBlueprintRun: vi.fn(), getGovernance: vi.fn(), me: vi.fn() }));
const approval = vi.hoisted(() => ({ pending: false }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ApprovalRequestDialog", () => ({
  useApproval: () => ({
    requires: () => false,
    guard: async (fn: () => Promise<unknown>) => (approval.pending ? { pending: true, request: null } : { pending: false, value: await fn() }),
  }),
}));

import { BlueprintPreviewStep, blockerField } from "@/components/BlueprintPreviewStep";
import { forgetPermissions } from "@/lib/usePermissions";

const blocking = (): ReturnType<typeof preview> => preview({
  management: {
    risk: "blocks", status: "ok", opnexus_address_known: true, carrying: [{ uuid: "u1", description: "Anti-lockout", automatic: true, who: ["opnexus"], interfaces: ["lan"] }], effects: [],
    findings: [{ who: "opnexus", sure: true, port: 443, interface: "wan", verdict: "block" }],
  },
});

const onGoValues = vi.fn();
const onPreviewed = vi.fn();
const onStarted = vi.fn();
const ALL = ["policy.read", "policy.write", "policy.deploy", "hosts.manage"];

async function shown(p = preview(), permissions = ALL, commentRequired = false) {
  m.me.mockResolvedValue({ authenticated: true, username: "admin", permissions });
  m.getGovernance.mockResolvedValue({ require_deploy_comment: commentRequired });
  m.previewBlueprintRun.mockResolvedValue(p);
  m.startBlueprintRun.mockResolvedValue(run({ status: "running" }));
  render(<BlueprintPreviewStep run={run({ status: "draft" })} hostName="fw-new" onGoValues={onGoValues} onPreviewed={onPreviewed} onStarted={onStarted} />);
  await screen.findByRole("button", { name: "blueprints.preview.start" });
  await act(async () => {});
}
const startButton = () => screen.getByRole("button", { name: "blueprints.preview.start" });

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  [onGoValues, onPreviewed, onStarted].forEach((fn) => fn.mockReset());
  approval.pending = false;
  forgetPermissions();
  setViewport(1280);
});

describe("preview: blockers", () => {
  it("lists the blockers on top, each with its text, and jumps to the field of a missing value", async () => {
    await shown(preview({
      can_start: false,
      blockers: [{ code: "BLUEPRINT_VARIABLE_MISSING", params: { variable: "LAN_NET", objects: "Allow LAN" } }, { code: "OUTBOUND_MODE_BLOCKS_PUSH", params: { host: "fw-new", mode: "automatic" } }],
      items: [previewItem({ verdict: "conflict", label: "Allow DNS", reason: { code: "differs", params: { name: "Allow DNS" } } })],
    }));
    const alert = screen.getByText("blueprints.preview.blockersTitle").closest("section") as HTMLElement;
    expect(within(alert).getByText(/err:BLUEPRINT_VARIABLE_MISSING/)).toBeInTheDocument();
    expect(within(alert).getByText(/err:OUTBOUND_MODE_BLOCKS_PUSH/)).toBeInTheDocument();
    expect(within(alert).getByText("Allow DNS", { selector: "strong" })).toBeInTheDocument();
    fireEvent.click(within(alert).getByRole("button", { name: /blueprints.preview.goToField/ }));
    expect(onGoValues).toHaveBeenCalledWith("LAN_NET");
    expect(within(alert).getAllByRole("button")).toHaveLength(1);   // only the variable blocker has a field to jump to
  });

  it("the start button stays off for a preview that cannot start, whatever else is ticked", async () => {
    await shown(preview({ can_start: false, blockers: [{ code: "BLUEPRINT_HOST_NOT_NEW", params: { host: "fw-new" } }] }));
    expect(startButton()).toBeDisabled();
    expect(screen.getByText("blueprints.preview.cannotStart")).toBeInTheDocument();
    fireEvent.click(startButton());
    expect(m.startBlueprintRun).not.toHaveBeenCalled();
  });

  it("a blocking verdict shows up as a blocker with its reason, a skipped one does not", async () => {
    await shown(preview({
      can_start: false,
      items: [
        previewItem({ id: "x1", label: "Needs alias", verdict: "alias_missing", reason: { code: "alias_missing", params: { alias: "NOPE", field: "source_net" } } }),
        previewItem({ id: "x2", label: "Guest rule", verdict: "not_applicable", reason: { code: "role_not_assigned", params: { roles: ["IF_GUEST"] } } }),
      ],
    }));
    const box = screen.getByText("blueprints.preview.blockersTitle").closest("section") as HTMLElement;
    expect(within(box).getByText("Needs alias")).toBeInTheDocument();
    expect(within(box).queryByText("Guest rule")).toBeNull();
  });

  it("blockerField knows which blockers point at a field", () => {
    expect(blockerField({ code: "BLUEPRINT_VARIABLE_MISSING", params: { variable: "A" } })).toBe("A");
    expect(blockerField({ code: "BLUEPRINT_VARIABLE_KIND", params: { variable: "B" } })).toBe("B");
    expect(blockerField({ code: "BLUEPRINT_ROLE_MISSING", params: { role: "IF_C" } })).toBe("IF_C");
    expect(blockerField({ code: "ROLE_INTERFACE_UNKNOWN", params: { interface: "IF_D" } })).toBe("IF_D");
    expect(blockerField({ code: "BLUEPRINT_HOST_NOT_NEW", params: { host: "x" } })).toBeNull();
  });
});

describe("preview: objects", () => {
  it("counts and filters by the chips", async () => {
    await shown(preview({
      counters: { create: 1, link: 1, skipped: 1, conflicts: 0, blockers: 0 },
      items: [previewItem({ id: "c", label: "Created", verdict: "create" }), previewItem({ id: "l", label: "Linked", verdict: "link" }), previewItem({ id: "s", label: "Skipped", verdict: "manual", kind: "ipsec_tunnel", stage: null })],
    }));
    const table = () => screen.getByRole("table");
    expect(within(table()).getAllByText(/Created|Linked|Skipped/)).toHaveLength(3);
    fireEvent.click(screen.getByRole("button", { name: /blueprints.preview.chip.link/ }));
    expect(within(table()).queryByText("Created")).toBeNull();
    expect(within(table()).getByText("Linked")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /blueprints.preview.chip.skipped/ }));
    expect(within(table()).getByText("Skipped")).toBeInTheDocument();
    expect(within(table()).queryByText("Linked")).toBeNull();
  });

  it("asks the server once on opening and tells the page (the run is ready after a preview)", async () => {
    await shown();
    expect(m.previewBlueprintRun).toHaveBeenCalledTimes(1);
    expect(onPreviewed).toHaveBeenCalledTimes(1);
  });

  it("shows a failed preview as an error with a way to try again", async () => {
    m.me.mockResolvedValue({ authenticated: true, username: "admin", permissions: ALL });
    m.getGovernance.mockResolvedValue({});
    m.previewBlueprintRun.mockRejectedValueOnce({ code: "BLUEPRINT_RUN_STATE" });
    render(<BlueprintPreviewStep run={run()} hostName="fw-new" onGoValues={onGoValues} onPreviewed={onPreviewed} onStarted={onStarted} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("err:BLUEPRINT_RUN_STATE");
    m.previewBlueprintRun.mockResolvedValue(preview());
    fireEvent.click(screen.getByRole("button", { name: /blueprints.preview.again/ }));
    await screen.findByRole("button", { name: "blueprints.preview.start" });
  });
});

describe("preview: starting", () => {
  it("without a sure finding the run starts at once and carries the token, no name and no tick", async () => {
    await shown();
    expect(screen.queryByLabelText(/blueprints.preview.typeName/)).toBeNull();
    expect(startButton()).toBeEnabled();
    fireEvent.click(startButton());
    await waitFor(() => expect(onStarted).toHaveBeenCalled());
    expect(m.startBlueprintRun).toHaveBeenCalledWith("run1", { preview_token: "a".repeat(64), acknowledge_management_risk: false, confirm_name: "", comment: "" });
  });

  it("a sure finding needs the tick AND the typed name: the button stays off until both are there", async () => {
    await shown(blocking());
    expect(startButton()).toBeDisabled();
    const tick = await screen.findByRole("checkbox");
    const name = screen.getByLabelText(/blueprints.preview.typeName/);
    // the tick alone
    fireEvent.click(tick);
    expect(startButton()).toBeDisabled();
    // the tick and a wrong name
    fireEvent.change(name, { target: { value: "fw-old" } });
    expect(startButton()).toBeDisabled();
    expect(name).toHaveAttribute("aria-invalid", "true");
    // the right name without the tick
    fireEvent.click(tick);
    fireEvent.change(name, { target: { value: "fw-new" } });
    expect(startButton()).toBeDisabled();
    // both
    fireEvent.click(tick);
    expect(startButton()).toBeEnabled();
    fireEvent.click(startButton());
    await waitFor(() => expect(onStarted).toHaveBeenCalled());
    expect(m.startBlueprintRun).toHaveBeenCalledWith("run1", { preview_token: "a".repeat(64), acknowledge_management_risk: true, confirm_name: "fw-new", comment: "" });
  });

  it("the button is off from the first moment for a sure finding: it never waits for the hint to appear", async () => {
    m.me.mockResolvedValue({ authenticated: true, username: "admin", permissions: ALL });
    m.getGovernance.mockResolvedValue({});
    m.previewBlueprintRun.mockResolvedValue(blocking());
    render(<BlueprintPreviewStep run={run()} hostName="fw-new" onGoValues={onGoValues} onPreviewed={onPreviewed} onStarted={onStarted} />);
    expect(await screen.findByRole("button", { name: "blueprints.preview.start" })).toBeDisabled();
  });

  it("shows what the way in stands on today, and rules that the firewall already covers, as hints", async () => {
    const p = blocking();
    p.management.effects = [{ kind: "shadowed", confidence: "probable", object: { kind: "rule", id: "r9", label: "Block guest" }, by: { uuid: "x", description: "Default allow LAN", automatic: false }, suggest: ["placement_top", "hierarchy_pre"] }];
    await shown(p);
    expect(screen.getByText("Anti-lockout (blueprints.preview.automatic)")).toBeInTheDocument();
    expect(screen.getByText(/blueprints.preview.effect \{"object":"Block guest","by":"Default allow LAN"\}/)).toBeInTheDocument();
  });

  it("a mandatory comment keeps the button off until there is one, and goes to the server", async () => {
    await shown(preview(), ALL, true);
    await waitFor(() => expect(screen.getByRole("textbox")).toBeRequired());
    expect(startButton()).toBeDisabled();
    fireEvent.change(screen.getByRole("textbox"), { target: { value: " Branch 12 " } });
    expect(startButton()).toBeEnabled();
    fireEvent.click(startButton());
    await waitFor(() => expect(m.startBlueprintRun).toHaveBeenCalled());
    expect(m.startBlueprintRun.mock.calls[0][1].comment).toBe("Branch 12");
  });

  it("an account without the right to deploy sees the button off and a note", async () => {
    await shown(preview(), ["policy.read"]);
    await waitFor(() => expect(startButton()).toBeDisabled());
    expect(screen.getByText("blueprints.noRight")).toBeInTheDocument();
  });

  it("an approval duty: the run is requested, not started, and the page says so", async () => {
    approval.pending = true;
    await shown();
    fireEvent.click(startButton());
    expect(await screen.findByText("blueprints.preview.requested")).toBeInTheDocument();
    expect(onStarted).not.toHaveBeenCalled();
    expect(m.startBlueprintRun).not.toHaveBeenCalled();
    expect(startButton()).toBeDisabled();
  });

  it("a refusal of the server stays on the page with its text", async () => {
    await shown();
    m.startBlueprintRun.mockRejectedValue({ code: "BLUEPRINT_RUN_STALE" });
    fireEvent.click(startButton());
    expect(await screen.findByText("err:BLUEPRINT_RUN_STALE")).toBeInTheDocument();
    expect(onStarted).not.toHaveBeenCalled();
  });
});
