import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// The IP version of an ASN alias: nothing is sent as long as none is picked, and one that was taken over stays untouched.
configure({ asyncUtilTimeout: 5000 });

const mocks = vi.hoisted(() => ({ update: vi.fn(), stored: null as string[] | null }));
vi.mock("next/navigation", () => ({ usePathname: () => "/aliases", useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: vi.fn() }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const alias = () => ({ id: "a1", name: "SOME_AS", type: "asn", content: "64496", proto: mocks.stored, description: "", enabled: true, created_at: "", updated_at: "u", target_host_ids: [], target_group_ids: [], policy_hierarchy_group_id: null, category_ids: [], categories_managed: false, workflow_state: "unassigned", workflow_counts: { active_targets: 0, targets: 0, retained: 0 }, deployments: [] });
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: ["policy.write", "policy.deploy"] }),
    listAliases: () => Promise.resolve([alias()]),
    updateAlias: (...a: unknown[]) => { mocks.update(...a); return Promise.resolve(alias()); },
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { ApprovalProvider } from "@/components/ApprovalRequestDialog";
import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { setViewport } from "@/test/viewport";
import AliasesPage from "../page";

beforeEach(() => { forgetPermissions(); resetApprovalStore(); setViewport(1440); mocks.update.mockReset(); });

async function openEditor() {
  render(<ApprovalProvider><AliasesPage /></ApprovalProvider>);
  fireEvent.click(await screen.findByRole("button", { name: /rules\.edit/ }));
  return (await screen.findByRole("option", { name: "asnAlias.none" })).closest("select")!;
}

async function save() {
  // "Save" stays grey until something changed: the description is changed in every case
  fireEvent.change(screen.getByPlaceholderText("Webserver Backends"), { target: { value: "changed" } });
  fireEvent.click(document.querySelector('button[type="submit"]')!);
  await waitFor(() => expect(mocks.update).toHaveBeenCalled());
  return mocks.update.mock.calls[0][1] as { proto: string[] | null };
}

describe("IP version of an ASN alias", () => {
  it("sends nothing while none is picked", async () => {
    mocks.stored = null;
    await openEditor();
    expect((await save()).proto).toBeNull();
  });

  it("sends the picked version", async () => {
    mocks.stored = null;
    fireEvent.change(await openEditor(), { target: { value: "IPv6" } });
    expect((await save()).proto).toEqual(["IPv6"]);
  });

  it("keeps both versions of a taken-over alias as they are", async () => {
    mocks.stored = ["IPv4", "IPv6"];
    const select = await openEditor();
    expect(select.value).toBe("both");          // not "no restriction": both are stored and sent
    expect((await save()).proto).toEqual(["IPv4", "IPv6"]);
  });

  it("clears a set version", async () => {
    mocks.stored = ["IPv4"];
    const select = await openEditor();
    expect(select.value).toBe("IPv4");
    fireEvent.change(select, { target: { value: "" } });
    expect((await save()).proto).toBeNull();
  });
});
