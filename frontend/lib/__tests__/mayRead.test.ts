import { renderHook, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// V-04: a role that holds nothing but hosts.read opened the dashboard and the browser console showed two 403s (approvals summary, governance
// settings): the background questions of the menu are not asked when the account does not hold the right to read the answer.
const fetchMock = vi.fn();
vi.stubGlobal("fetch", fetchMock);

import { forgetMayRead } from "@/lib/mayRead";
import { refreshApprovals, resetApprovalStore } from "@/lib/approval";
import { resetBlueprintSwitch, useBlueprintNav } from "@/lib/blueprintNav";
import { forgetRuleLifecycle, useRuleLifecycle } from "@/lib/ruleLifecycle";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
let permissions: string[] | undefined;
const asked = () => fetchMock.mock.calls.map((c) => String(c[0]));

beforeEach(() => {
  fetchMock.mockReset();
  forgetMayRead(); resetApprovalStore(); resetBlueprintSwitch(); forgetRuleLifecycle();
  permissions = ["hosts.read"];
  fetchMock.mockImplementation((url: string) => {
    if (url.includes("/api/auth/me")) return Promise.resolve(json({ username: "v", role: "custom", permissions }));
    if (url.includes("/api/approvals/summary")) return Promise.resolve(json({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }));
    if (url.includes("/api/settings/governance")) return Promise.resolve(json({ blueprints_enabled: true, rule_lifecycle_enabled: true }));
    return Promise.resolve(json({}, 404));
  });
});

describe("no question without the right to read the answer", () => {
  it("the approval summary is not asked by an account without approvals.read", async () => {
    await refreshApprovals();
    expect(asked().some((u) => u.includes("/api/approvals/summary"))).toBe(false);
  });

  it("but it is asked when the right is held", async () => {
    permissions = ["hosts.read", "approvals.read"];
    await refreshApprovals();
    expect(asked().some((u) => u.includes("/api/approvals/summary"))).toBe(true);
  });

  it("the Blueprints switch (governance settings) is not asked without governance.read", async () => {
    const { result } = renderHook(() => useBlueprintNav());
    await waitFor(() => expect(result.current.loaded).toBe(true));
    expect(result.current.enabled).toBe(false);
    expect(asked().some((u) => u.includes("/api/settings/governance"))).toBe(false);
  });

  it("the rule lifecycle switch is not asked without governance.read", async () => {
    const { result } = renderHook(() => useRuleLifecycle());
    await waitFor(() => expect(asked().some((u) => u.includes("/api/auth/me"))).toBe(true));
    await new Promise((r) => setTimeout(r, 30));
    expect(result.current).toBeNull();
    expect(asked().some((u) => u.includes("/api/settings/governance"))).toBe(false);
  });

  it("an account that holds governance.read gets its answers as before", async () => {
    permissions = ["governance.read", "policy.read"];
    const { result } = renderHook(() => useBlueprintNav());
    await waitFor(() => expect(result.current.enabled).toBe(true));
  });

  it("an answer without a list of rights (older server) does not hold anything back", async () => {
    permissions = undefined;
    await refreshApprovals();
    expect(asked().some((u) => u.includes("/api/approvals/summary"))).toBe(true);
  });
});
