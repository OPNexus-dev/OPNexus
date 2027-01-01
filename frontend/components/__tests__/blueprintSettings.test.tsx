import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// R20 WP4: the switch "Blueprints" in Settings > Features. Default off; saving sends the version the form was filled from (R23),
// shows the server's answer, tells the menus at once, and goes back to the old state when the save fails.
const m = vi.hoisted(() => ({
  getOidcSettings: vi.fn(), getGovernance: vi.fn(), listRoles: vi.fn(), setBlueprintsEnabled: vi.fn(), updateGovernance: vi.fn(), setRequireDeployComment: vi.fn(),
}));
const shown = vi.hoisted(() => ({ toasts: [] as string[] }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  locale: "en-GB", language: "en", errorMessage: (e: unknown) => `err:${(e as { code?: string }).code ?? "?"}`,
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(["roles.manage"]), readOnly: false }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (text: string) => { shown.toasts.push(text); } }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { ApiError } from "@/lib/api";
import { GovernanceSwitches } from "@/components/GovernanceSwitches";
import { resetBlueprintSwitch, useBlueprintNav } from "@/lib/blueprintNav";

const oidc = { enabled: false, display_name: "SSO", issuer: null, client_id: null, scopes: "openid", groups_claim: "groups", role_mappings: [], secret_set: false, version: "o1" };
const gov = (on: boolean, version = "g1") => ({ operators_may_deploy: true, require_deploy_comment: false, blueprints_enabled: on, version });

function Probe() { const n = useBlueprintNav(); return <p data-testid="probe">{n.enabled ? "on" : "off"}</p>; }
const box = () => screen.findByRole("checkbox", { name: /blueprints\.settings\.enable/ });

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  shown.toasts = []; resetBlueprintSwitch();
  m.getOidcSettings.mockResolvedValue(oidc);
  m.listRoles.mockResolvedValue([]);
  m.getGovernance.mockResolvedValue(gov(false));
});
afterEach(() => resetBlueprintSwitch());

describe("settings switch Blueprints", () => {
  it("is off by default and shows what the server says", async () => {
    render(<GovernanceSwitches part="features" />);
    expect(await box()).not.toBeChecked();
    m.getGovernance.mockResolvedValue(gov(true));
    const view = render(<GovernanceSwitches part="features" />);
    await waitFor(() => expect(view.container.querySelector("input[type=checkbox]:checked")).not.toBeNull());
  });

  it("an older server that does not send the field counts as off", async () => {
    m.getGovernance.mockResolvedValue({ operators_may_deploy: true, version: "g1" });
    render(<GovernanceSwitches part="features" />);
    expect(await box()).not.toBeChecked();
  });

  it("saving sends the value with the loaded version and tells the menus at once", async () => {
    m.setBlueprintsEnabled.mockResolvedValue(gov(true, "g2"));
    render(<><Probe /><GovernanceSwitches part="features" /></>);
    const checkbox = await box();
    await waitFor(() => expect(m.getGovernance).toHaveBeenCalled());
    await waitFor(() => expect(screen.getByTestId("probe")).toHaveTextContent("off"));
    fireEvent.click(checkbox);
    await waitFor(() => expect(m.setBlueprintsEnabled).toHaveBeenCalledWith(true, "g1"));
    await waitFor(() => expect(screen.getByTestId("probe")).toHaveTextContent("on"));
    expect(checkbox).toBeChecked();
    expect(shown.toasts).toContain("sso.dutiesSaved");
    // the second save uses the version of the first answer
    m.setBlueprintsEnabled.mockResolvedValue(gov(false, "g3"));
    fireEvent.click(checkbox);
    await waitFor(() => expect(m.setBlueprintsEnabled).toHaveBeenLastCalledWith(false, "g2"));
    await waitFor(() => expect(screen.getByTestId("probe")).toHaveTextContent("off"));
  });

  it("a refused save puts the switch back and says why", async () => {
    m.setBlueprintsEnabled.mockRejectedValue(new ApiError(403, "no", "FORBIDDEN"));
    render(<><Probe /><GovernanceSwitches part="features" /></>);
    const checkbox = await box();
    fireEvent.click(checkbox);
    expect(await screen.findByText("err:FORBIDDEN")).toBeInTheDocument();
    expect(checkbox).not.toBeChecked();
    expect(screen.getByTestId("probe")).toHaveTextContent("off");
  });

  it("changed in the meantime: the conflict notice appears and the switch goes back", async () => {
    m.setBlueprintsEnabled.mockRejectedValue(new ApiError(409, "changed", "EDIT_CONFLICT_BY", { by: "alice", at: "2026-12-04T10:30:00Z" }));
    render(<GovernanceSwitches part="features" />);
    const checkbox = await box();
    fireEvent.click(checkbox);
    expect(await screen.findByTestId("edit-conflict")).toBeInTheDocument();
    expect(checkbox).not.toBeChecked();
  });
});
