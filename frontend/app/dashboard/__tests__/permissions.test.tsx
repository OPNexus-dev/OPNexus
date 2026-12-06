import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

let held: string[] | null;
const calls: Record<string, ReturnType<typeof vi.fn>> = {};
const host = { id: "h1", name: "fw1", status: "online", carp_status: null, cluster_name: null, gateways: null, api_rights_missing: null };

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = new Proxy({} as Record<string, unknown>, {
    get: (_t, key: string) => {
      if (key === "me") return () => Promise.resolve(held === null
        ? { authenticated: true, role: "admin" }
        : { authenticated: true, role: "custom", permissions: held, read_only: true });
      if (key === "dashboard") return (...a: unknown[]) => { calls.dashboard(...a); return Promise.resolve({ hosts: [host], pending_actions: [], recent_activity: [] }); };
      if (key === "settings") return () => Promise.resolve({ setup_done: true });
      if (key === "hostMaintenance") return (...a: unknown[]) => { calls.hostMaintenance(...a); return Promise.resolve({ state: { firmware_status: "update" } }); };
      if (key === "listCompliance") return (...a: unknown[]) => { calls.listCompliance(...a); return Promise.resolve([]); };
      if (key === "notificationProblems") return (...a: unknown[]) => { calls.notificationProblems(...a); return Promise.resolve([]); };
      return () => Promise.resolve([]);
    },
  });
  return { ...actual, api };
});

import { forgetPermissions } from "@/lib/usePermissions";
import DashboardPage from "../page";

beforeEach(() => {
  forgetPermissions();
  for (const k of ["dashboard", "hostMaintenance", "listCompliance", "notificationProblems"]) calls[k] = vi.fn();
});

describe("dashboard asks only for what the role may read (R29b)", () => {
  it("a role with hosts.read only sends none of the calls that would be refused, and hides the cards that need them", async () => {
    held = ["hosts.read"];
    render(<DashboardPage />);
    await waitFor(() => expect(calls.dashboard).toHaveBeenCalled());
    await screen.findByText("fw1");
    await new Promise((r) => setTimeout(r, 50));
    expect(calls.hostMaintenance).not.toHaveBeenCalled();      // GET /api/hosts/{id}/maintenance: maintenance.read
    expect(calls.listCompliance).not.toHaveBeenCalled();       // GET /api/compliance: security.read
    expect(calls.notificationProblems).not.toHaveBeenCalled(); // GET /api/notifications/problems: notifications.read
    expect(screen.queryByText("dashboard.securityPosture")).toBeNull();
    expect(screen.queryByText("dashboard.securityAndExpiryWarnings")).toBeNull();
    expect(screen.getByText("dashboard.fleetHealth")).toBeInTheDocument();
  });

  it("a role with hosts.read only gets no audit card and no open-actions card (the server leaves their data out), one with the right gets them", async () => {
    held = ["hosts.read"];
    const first = render(<DashboardPage />);
    await screen.findByText("fw1");
    expect(screen.queryByText("dashboard.activity")).toBeNull();
    expect(screen.queryAllByText("dashboard.pendingActions")).toHaveLength(0);
    first.unmount();
    forgetPermissions();
    held = ["hosts.read", "audit.read", "vpn.read"];
    render(<DashboardPage />);
    await screen.findByText("fw1");
    await screen.findByText("dashboard.activity");
    expect(screen.getAllByText("dashboard.pendingActions").length).toBeGreaterThan(0);
  });

  it("asks for each call as soon as the matching permission is held", async () => {
    held = ["hosts.read", "maintenance.read", "security.read", "notifications.read"];
    render(<DashboardPage />);
    await waitFor(() => expect(calls.hostMaintenance).toHaveBeenCalledWith("h1"));
    await waitFor(() => expect(calls.listCompliance).toHaveBeenCalled());
    await waitFor(() => expect(calls.notificationProblems).toHaveBeenCalled());
    expect(screen.getByText("dashboard.securityPosture")).toBeInTheDocument();
  });

  it("only the call the role may make is made", async () => {
    held = ["hosts.read", "security.read"];
    render(<DashboardPage />);
    await waitFor(() => expect(calls.listCompliance).toHaveBeenCalled());
    await screen.findByText("fw1");
    await new Promise((r) => setTimeout(r, 50));
    expect(calls.hostMaintenance).not.toHaveBeenCalled();
    expect(calls.notificationProblems).not.toHaveBeenCalled();
  });

  it("a server that does not say what the account holds is asked everything, as before", async () => {
    held = null;       // the server says nothing about permissions: nothing is held back
    render(<DashboardPage />);
    await waitFor(() => expect(calls.hostMaintenance).toHaveBeenCalledWith("h1"));
    await waitFor(() => expect(calls.listCompliance).toHaveBeenCalled());
    await waitFor(() => expect(calls.notificationProblems).toHaveBeenCalled());
    expect(screen.getByText("dashboard.securityAndExpiryWarnings")).toBeInTheDocument();
  });
});
