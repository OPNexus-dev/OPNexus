import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Found in the 1.43.1 live test: a custom role with nothing but hosts.read opened /hosts and saw "Your role does not include this
// permission" instead of its firewalls. The page asked for the hierarchy groups (policy.read) together with the host list, and the 403 of
// that background question failed the whole page. The groups are only a column and a form field: without policy.read they are not asked.
let held: string[];
const asked: string[] = [];
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: true }),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw-branch-1", base_url: "https://192.0.2.1", status: "online", enabled: true, verify_tls: true, policy_hierarchy_group_id: null }]),
    listPolicyHierarchyGroups: () => {
      asked.push("groups");
      return held.includes("policy.read") ? Promise.resolve([]) : Promise.reject(new actual.ApiError(403, "forbidden", "PERMISSION_MISSING", { permission: "policy.read" }));
    },
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { forgetMayRead } from "@/lib/mayRead";
import { setViewport } from "@/test/viewport";
import HostsPage from "../page";

beforeEach(() => { forgetPermissions(); forgetMayRead(); asked.length = 0; setViewport(1440); });

describe("hosts page for a role that may only read hosts", () => {
  it("shows the firewalls and does not ask for the hierarchy groups", async () => {
    held = ["hosts.read"];
    render(<HostsPage />);
    expect((await screen.findAllByText("fw-branch-1")).length).toBeGreaterThan(0);
    expect(asked).toEqual([]);
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("still asks for them when policy.read is held", async () => {
    held = ["hosts.read", "policy.read"];
    render(<HostsPage />);
    expect((await screen.findAllByText("fw-branch-1")).length).toBeGreaterThan(0);
    await waitFor(() => expect(asked).toEqual(["groups"]));
  });
});
