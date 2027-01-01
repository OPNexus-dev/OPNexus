import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { forgetPermissions } from "@/lib/usePermissions";
import type { FleetAccounts, FleetMatrix, FleetRow } from "@/lib/fleetSettings";

// The fleet settings page (1.47, A-7): the matrix comes from the stored configurations; the user and group rows are personal data, asked for only with
// hosts.accounts (otherwise a lock with the reason, no request, no name); marked cells say so in text; "only differences" and the filters work.
let held: string[];
const getFleetSettings = vi.fn();
const getFleetAccounts = vi.fn();
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn() }) }));
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: true }),
    getFleetSettings: (...a: unknown[]) => getFleetSettings(...a),
    getFleetAccounts: (...a: unknown[]) => getFleetAccounts(...a),
  },
}));

import { ApiError } from "@/lib/api";
import FleetSettingsPage from "../page";

const okBackup = { state: "ok" as const, at: "2026-12-19T01:00:00+00:00" };
const hosts = [
  { id: "a", name: "fw-a", cluster: "ha-1", groups: ["Branches"], backup: okBackup },
  { id: "b", name: "fw-b", cluster: "ha-1", groups: [], backup: okBackup },
  { id: "c", name: "fw-c", cluster: null, groups: [], backup: { state: "none" as const, at: null } },
];
const row = (key: string, over: Partial<FleetRow> = {}): FleetRow => ({
  key, area: "system", kind: "setting", type: "text", name: null, note: null, compare: true, cells: {}, differs: false, baseline: null, tie: false, deviating: [], reference: false, ...over,
});
const matrix = (over: Partial<FleetMatrix> = {}): FleetMatrix => ({
  hosts, reference: null, truncated: [],
  rows: [
    row("system.language", { cells: { a: "en_US", b: "en_US" } }),
    row("system.timezone", { note: "guarded_change", cells: { a: "Europe/Berlin", b: "UTC" }, differs: true, tie: true, deviating: ["a", "b"] }),
    row("tunable:kern.x", { area: "tunables", kind: "tunable", type: "tunable", name: "kern.x", cells: { a: "1", b: null }, differs: true, baseline: null, deviating: ["a"] }),
  ],
  ...over,
});
const accountRows: FleetRow[] = [
  row("user:alice", { area: "accounts", kind: "user", type: "account", name: "alice", cells: { a: "enabled|2fa", b: "disabled" }, differs: true, tie: true, deviating: ["a", "b"] }),
];
const accounts = (): FleetAccounts => ({ rows: accountRows, truncated: [] });

beforeEach(() => {
  forgetPermissions();
  setViewport(1440);
  getFleetSettings.mockReset();
  getFleetAccounts.mockReset();
  getFleetSettings.mockResolvedValue(matrix());
  getFleetAccounts.mockResolvedValue(accounts());
});

describe("the fleet settings page", () => {
  it("shows a column per firewall, the pair above its nodes, and says in text where a firewall has no backup", async () => {
    held = ["hosts.read"];
    render(<FleetSettingsPage />);
    expect(await screen.findByRole("columnheader", { name: /fw-a/ })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "ha-1" })).toHaveAttribute("colspan", "2");
    expect(screen.getByRole("columnheader", { name: "fleetSettings.firewalls.single" })).toBeInTheDocument();
    expect(screen.getAllByText("fleetSettings.cell.none").length).toBeGreaterThan(0);        // fw-c: the cell says "no backup", it is no error
    expect(screen.getByText("fleetSettings.notice.noBackups")).toBeInTheDocument();
  });

  it("marks a differing cell with text, not only with a color", async () => {
    held = ["hosts.read"];
    render(<FleetSettingsPage />);
    const tunable = (await screen.findByRole("rowheader", { name: /kern.x/ })).closest("tr")!;
    const cells = within(tunable).getAllByRole("cell");
    expect(cells[0]).toHaveAttribute("data-deviating", "true");
    expect(cells[0]).toHaveTextContent("fleetSettings.cell.differs");
    expect(cells[1]).not.toHaveAttribute("data-deviating");
    expect(cells[1]).toHaveTextContent("fleetSettings.values.default");                       // a tunable the firewall does not set: its default
  });

  it("says why a row is display only", async () => {
    held = ["hosts.read"];
    render(<FleetSettingsPage />);
    const tz = (await screen.findByRole("rowheader", { name: /system_timezone/ })).closest("tr")!;
    expect(within(tz).getByRole("button", { name: "fleetSettings.notes.guarded_change" })).toBeInTheDocument();
    const lang = screen.getByRole("rowheader", { name: /system_language/ }).closest("tr")!;
    expect(within(lang).queryByRole("button")).toBeNull();
  });

  it("with hosts.accounts: asks for the user and group rows and shows them, the second factor as a badge", async () => {
    held = ["hosts.read", "hosts.accounts"];
    render(<FleetSettingsPage />);
    expect(await screen.findByRole("rowheader", { name: /alice/ })).toBeInTheDocument();
    expect(getFleetAccounts).toHaveBeenCalledTimes(1);
    expect(screen.getByText("fleetSettings.values.twoFactor")).toBeInTheDocument();
    expect(screen.queryByRole("note")).toBeNull();
  });

  it("without hosts.accounts: no request for them, a lock with the reason in their place, no name", async () => {
    held = ["hosts.read"];
    const { container } = render(<FleetSettingsPage />);
    const lock = await screen.findByRole("note");
    expect(lock).toHaveAttribute("aria-label");                                         // (the catalog text itself is checked in PermissionLockNotice.test)
    expect(screen.getByText(/permissionLock.notice.title/)).toBeInTheDocument();
    expect(getFleetAccounts).not.toHaveBeenCalled();
    expect(container.textContent).not.toContain("alice");
  });

  it("a refusal from the server (the right was taken away meanwhile) turns into the same lock", async () => {
    held = ["hosts.read", "hosts.accounts"];
    getFleetAccounts.mockRejectedValue(new ApiError(403, "no", "PERMISSION_MISSING", { permission: "hosts.accounts" }));
    render(<FleetSettingsPage />);
    expect(await screen.findByRole("note")).toBeInTheDocument();
  });

  it("'only differences' hides the rows that are the same everywhere; the lock stays", async () => {
    held = ["hosts.read"];
    render(<FleetSettingsPage />);
    await screen.findByRole("rowheader", { name: /system_language/ });
    fireEvent.click(screen.getByRole("checkbox", { name: "fleetSettings.onlyDiffs" }));
    expect(screen.queryByRole("rowheader", { name: /system_language/ })).toBeNull();
    expect(screen.getByRole("rowheader", { name: /system_timezone/ })).toBeInTheDocument();
    expect(screen.getByRole("note")).toBeInTheDocument();
  });

  it("a chosen reference firewall is asked for again and marked", async () => {
    held = ["hosts.read"];
    render(<FleetSettingsPage />);
    await screen.findByRole("columnheader", { name: /fw-a/ });
    getFleetSettings.mockResolvedValue(matrix({ reference: { host_id: "b", state: "ok" } }));
    fireEvent.change(screen.getByLabelText("fleetSettings.reference.label"), { target: { value: "b" } });
    await waitFor(() => expect(getFleetSettings).toHaveBeenLastCalledWith("b"));
    expect(await screen.findByText("fleetSettings.reference.badge")).toBeInTheDocument();
    expect(screen.getByText(/fleetSettings\.legend\.reference/)).toBeInTheDocument();
  });

  it("filters the firewalls by pair", async () => {
    held = ["hosts.read"];
    render(<FleetSettingsPage />);
    await screen.findByRole("columnheader", { name: /fw-a/ });
    fireEvent.change(screen.getByLabelText("fleetSettings.firewalls.label"), { target: { value: "c:ha-1" } });
    expect(screen.queryByRole("columnheader", { name: /fw-c/ })).toBeNull();
    expect(screen.getByRole("columnheader", { name: /fw-b/ })).toBeInTheDocument();
  });

  it("says so when the answer cannot be loaded", async () => {
    held = ["hosts.read"];
    getFleetSettings.mockRejectedValue(new Error("boom"));
    render(<FleetSettingsPage />);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
  });
});
