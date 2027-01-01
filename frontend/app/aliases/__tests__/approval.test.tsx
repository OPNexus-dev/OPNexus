import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// R18 F1 on a page: deleting an alias that is rolled out needs an approval when the server says so; the list shows "request open".
configure({ asyncUtilTimeout: 5000 });

const mocks = vi.hoisted(() => ({ deleted: [] as string[], requestApproval: vi.fn(), toast: vi.fn(), open: false }));
vi.mock("next/navigation", () => ({ usePathname: () => "/aliases", useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (...a: unknown[]) => mocks.toast(...a) }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const alias = { id: "a1", name: "ADMINS", type: "host", content: "10.0.0.1", description: "", enabled: true, created_at: "", updated_at: "", target_host_ids: ["h1"], target_group_ids: [], policy_hierarchy_group_id: null, workflow_state: "synced", workflow_counts: { active_targets: 1, targets: 1, retained: 0 }, deployments: [] };
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: ["approvals.read"] }),
    listAliases: () => Promise.resolve([alias]),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online" }]),
    getInterfaceRoles: () => Promise.resolve({ roles: [] }),
    approvalSummary: () => Promise.resolve({ enabled: true, mode: "all", applies_to: "everyone", exempt: false, host_ids: [], open: mocks.open ? 1 : 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve(mocks.open ? [{ id: "req-9", status: "open", route_key: "aliases.deploy", items: [{ object_kind: "alias", object_id: "a1", action: "deploy", host_id: null }] }] : []),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    requestApproval: (...a: unknown[]) => mocks.requestApproval(...a),
    deleteAlias: (id: string) => {
      mocks.deleted.push(id);
      const error = new actual.ApiError(409, "approval", "APPROVAL_REQUIRED", { hosts: "fw1", host_ids: ["h1"], route_key: "aliases.delete", can_request: true } as never);
      error.call = { method: "DELETE", path: `/api/aliases/${id}`, query: {}, body: null };
      return Promise.reject(error);
    },
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { ApprovalProvider } from "@/components/ApprovalRequestDialog";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { setViewport } from "@/test/viewport";
import AliasesPage from "../page";

beforeEach(() => {
  forgetPermissions(); resetApprovalStore(); setViewport(1440);
  mocks.deleted.length = 0; mocks.open = false; mocks.toast.mockReset();
  mocks.requestApproval.mockReset().mockResolvedValue({ id: "req-1", status: "open", expires_at: "2026-12-08T10:00:00Z" });
});

describe("aliases page and approvals", () => {
  it("deleting an alias that needs an approval opens the request dialog; one click, one request, no second delete", async () => {
    render(<ApprovalProvider><AliasesPage /></ApprovalProvider>);
    const del = await screen.findByRole("button", { name: /rules\.delete/ });
    fireEvent.click(del);
    await screen.findByRole("dialog", { name: "approvals.request.title" });
    fireEvent.click(screen.getByRole("button", { name: "approvals.request.submit" }));
    await screen.findByText("approvals.request.doneTitle");
    fireEvent.click(screen.getAllByRole("button", { name: "common.close" }).at(-1)!);
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "approvals.request.title" })).toBeNull());
    await new Promise((r) => setTimeout(r, 30));
    expect(mocks.deleted).toEqual(["a1"]);
    expect(mocks.toast).not.toHaveBeenCalled();   // nothing was deleted: no "alias deleted"
    expect(mocks.requestApproval).toHaveBeenCalledWith({ method: "DELETE", path: "/api/aliases/a1", query: {}, body: null }, "");
  });

  it("an alias with an open request carries the badge in the list; one without does not", async () => {
    render(<ApprovalProvider><AliasesPage /></ApprovalProvider>);
    await screen.findByText("ADMINS");
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByText("approvals.badge.open")).toBeNull();
    document.body.replaceChildren();
    resetApprovalStore();
    mocks.open = true;
    render(<ApprovalProvider><AliasesPage /></ApprovalProvider>);
    expect(await screen.findByText("approvals.badge.open")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("link", { name: "approvals.badge.open" })).toHaveAttribute("href", "/approvals/req-9"));
  });
});
