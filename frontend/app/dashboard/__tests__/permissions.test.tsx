import { render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi, type Mock } from "vitest";

let held: string[] | null;
let role = "custom";
let roleName: string | undefined;
const calls: Record<string, Mock<(...a: unknown[]) => unknown>> = {};
const host = { id: "h1", name: "fw1", status: "online", carp_status: null, cluster_name: null, gateways: null, api_rights_missing: null };

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }) }));
vi.mock("@/components/LanguageProvider", async () => {
  const { englishLanguage } = await import("@/test/language");
  return { useLanguage: () => englishLanguage() };
});
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = new Proxy({} as Record<string, unknown>, {
    get: (_t, key: string) => {
      if (key === "me") return () => Promise.resolve(held === null
        ? { authenticated: true, role: "admin" }
        : { authenticated: true, role, role_name: roleName, permissions: held, read_only: true });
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
  role = "custom";
  roleName = undefined;
  for (const k of ["dashboard", "hostMaintenance", "listCompliance", "notificationProblems"]) calls[k] = vi.fn();
});

const RIGHT = {
  audit: "Read the audit trail and the change report",
  security: "See security findings and compliance",
};

describe("dashboard asks only for what the role may read (R29b) and shows a lock where the right is missing (A-15)", () => {
  it("a role with hosts.read only sends none of the calls that would be refused and sees locked cards with the right named", async () => {
    held = ["hosts.read"];
    render(<DashboardPage />);
    await waitFor(() => expect(calls.dashboard).toHaveBeenCalled());
    await screen.findByText("fw1");
    await screen.findByRole("group", { name: `Activity: locked. You need the right “${RIGHT.audit}”.` });
    await new Promise((r) => setTimeout(r, 50));
    expect(calls.hostMaintenance).not.toHaveBeenCalled();      // GET /api/hosts/{id}/maintenance: maintenance.read
    expect(calls.listCompliance).not.toHaveBeenCalled();       // GET /api/compliance: security.read
    expect(calls.notificationProblems).not.toHaveBeenCalled(); // GET /api/notifications/problems: notifications.read
    expect(screen.getByRole("group", { name: `Security posture: locked. You need the right “${RIGHT.security}”.` })).toBeInTheDocument();
    expect(screen.getAllByRole("group", { name: /^Pending actions: locked\. You need one of these rights: / })[0]).toBeInTheDocument();
    expect(screen.getByRole("group", { name: /^Security & expiry warnings: locked\. You need one of these rights/ })).toBeInTheDocument();
    expect(screen.getByText("Fleet/CARP health")).toBeInTheDocument();
  });

  it("a custom role is named by the name it was given, not by its key; the key of the right stays off the screen (U3b)", async () => {
    held = ["hosts.read"];
    role = "u3b-viewer";
    roleName = "U3b Viewer";
    render(<DashboardPage />);
    const card = await screen.findByRole("group", { name: /^Activity: locked/ });
    expect(await within(card).findByText(/Your role “U3b Viewer” is a custom role/)).toBeInTheDocument();
    expect(card).not.toHaveTextContent("u3b-viewer");
    expect(card).not.toHaveTextContent("audit.read");
  });

  it("the lock names the right in plain words, who can change it and (custom role) where roles are managed", async () => {
    held = ["hosts.read"];
    render(<DashboardPage />);
    const card = await screen.findByRole("group", { name: /^Activity: locked/ });
    expect(within(card).getByText(`You need the right “${RIGHT.audit}” to see this.`, { exact: false })).toBeInTheDocument();
    expect(card).not.toHaveTextContent("audit.read");
    expect(await within(card).findByText(/Your role “custom” is a custom role/)).toBeInTheDocument();
    expect(within(card).queryByRole("link")).toBeNull();                       // no roles.manage: no link to the roles
    expect(card.querySelector("svg[aria-hidden='true']")).not.toBeNull();     // the icon is decoration; the sentence says it
  });

  it("a built-in role is told to ask an administrator, a custom role that may manage roles gets the link", async () => {
    held = ["hosts.read"];
    role = "read_only";
    const first = render(<DashboardPage />);
    const card = await screen.findByRole("group", { name: /^Activity: locked/ });
    expect(within(card).getByText("Ask a person with administrator rights.")).toBeInTheDocument();
    first.unmount();
    forgetPermissions();
    held = ["hosts.read", "roles.manage"];
    role = "custom";
    render(<DashboardPage />);
    const again = await screen.findByRole("group", { name: /^Activity: locked/ });
    expect(await within(again).findByRole("link", { name: "Open the roles" })).toHaveAttribute("href", "/users/roles");
  });

  it("the tiles of a role without the right are locked tiles, the others stay tiles", async () => {
    held = ["hosts.read"];
    const { container } = render(<DashboardPage />);
    await screen.findByText("fw1");
    await waitFor(() => expect(container.querySelectorAll("[data-locked-tile]").length).toBe(2));
    expect(screen.getByText("Managed firewalls")).toBeInTheDocument();
  });

  it("a role that holds the right gets the content, not the lock (one of several rights is enough)", async () => {
    held = ["hosts.read", "audit.read", "vpn.read"];
    render(<DashboardPage />);
    await screen.findByText("fw1");
    await screen.findByText("Activity");
    expect(screen.queryByRole("group", { name: /^Activity: locked/ })).toBeNull();
    expect(screen.queryByRole("group", { name: /^Pending actions: locked/ })).toBeNull();
    expect(screen.getAllByText("Pending actions").length).toBeGreaterThan(0);
    expect(screen.getByRole("group", { name: /^Security posture: locked/ })).toBeInTheDocument();
  });

  it("asks for each call as soon as the matching permission is held", async () => {
    held = ["hosts.read", "maintenance.read", "security.read", "notifications.read"];
    render(<DashboardPage />);
    await waitFor(() => expect(calls.hostMaintenance).toHaveBeenCalledWith("h1"));
    await waitFor(() => expect(calls.listCompliance).toHaveBeenCalled());
    await waitFor(() => expect(calls.notificationProblems).toHaveBeenCalled());
    expect(screen.getByText("Security posture")).toBeInTheDocument();
    expect(screen.queryByRole("group", { name: /^Security posture: locked/ })).toBeNull();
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

  it("a server that does not say what the account holds is asked everything and locks nothing, as before", async () => {
    held = null;       // the server says nothing about permissions: nothing is held back
    const { container } = render(<DashboardPage />);
    await waitFor(() => expect(calls.hostMaintenance).toHaveBeenCalledWith("h1"));
    await waitFor(() => expect(calls.listCompliance).toHaveBeenCalled());
    await waitFor(() => expect(calls.notificationProblems).toHaveBeenCalled());
    expect(screen.getByText("Security & expiry warnings")).toBeInTheDocument();
    expect(container.querySelector("[data-locked-card]")).toBeNull();
  });
});
